//! Processes, as `/proc` shows them.
//!
//! The files are parsed as Linux writes them, down to their separators: anything else is
//! `InvalidData`.

use std::{
    ffi::OsStr,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    mem,
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
    str::{self, FromStr},
    sync::Once,
};

/// The start time of the process with the given pid, in clock ticks since boot.
///
/// Fails with `NotFound` if there's no such process, also if it goes during the call.
pub fn start_time(pid: u32) -> io::Result<u64> {
    // The main thread's, which is the process's: `/proc/<pid>/stat` sums some of its fields over
    // all the threads, which takes as long as they are many.
    let stat = with_path(format_args!("/proc/{pid}/task/{pid}/stat"), |path| {
        File::open(path)
    })?;
    let mut buf = [0; 1024];

    start_time_in(read(stat, &mut buf)?)
}

/// The real uid of the process with the given pid: that of the user who runs it, also when it
/// runs a setuid program.
///
/// It's the uid of whichever process has the pid during the call: for the uid of a particular
/// process, bracket the call with [`start_time`] calls that give that process's start time.
///
/// Fails with `NotFound` if there's no such process, also if it goes during the call.
pub fn real_uid(pid: u32) -> io::Result<u32> {
    let status = with_path(format_args!("/proc/{pid}/status"), |path| File::open(path))?;

    real_uid_in(status)
}

/// The pid of the process that `pidfd` refers to, as `/proc` numbers processes.
///
/// `None` once the process has been reaped, and if it's in a pid namespace that `/proc` doesn't
/// show. Fails with `InvalidInput` if `pidfd` is no pidfd.
///
/// Linux tells the pid through its `PIDFD_GET_INFO` ioctl, from 6.13 on. Before, the pid is read
/// from the pidfd's fdinfo, with a warning the first time: anyone with a copy of the pidfd can
/// slow that read down, by taking file locks on the pidfd.
pub fn pidfd_pid(pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
    let fd = pidfd.as_raw_fd();
    let link = with_path(format_args!("/proc/self/fd/{fd}"), |path| {
        fs::read_link(path)
    })?;
    // First, as another kind of fd can take the ioctl's number for another request, and have a
    // `Pid:` line in its fdinfo too: a DMA buffer's holds the name that its owner gives it.
    ensure_pidfd(link.as_os_str())?;
    match info_pid(pidfd) {
        Err(e) if is_unknown_ioctl(&e) => {
            static WARNED: Once = Once::new();
            WARNED.call_once(|| {
                eprintln!(
                    "allowd: Linux lacks the PIDFD_GET_INFO ioctl ({e}), so pids are read from \
                     the fdinfo of pidfds, which anyone with a copy of a pidfd can slow down"
                );
            });
        }
        result => return result,
    }

    fdinfo_pid(pidfd)
}

/// Fails with `InvalidInput` unless `link`, what `/proc/self/fd/<fd>` links to, is a pidfd's.
fn ensure_pidfd(link: &OsStr) -> io::Result<()> {
    if link != PIDFD_LINK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a pidfd"));
    }

    Ok(())
}

/// Same as [`pidfd_pid`], from Linux's `PIDFD_GET_INFO` ioctl.
fn info_pid(pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
    // SAFETY: `pidfd_info` is made of integers alone, which zeroes are valid values of. Its
    // `mask` of 0 asks for nothing more than what Linux always tells, the pid among it.
    let mut info: libc::pidfd_info = unsafe { mem::zeroed() };
    // SAFETY: The ioctl writes no more than the size that its number holds, that of `info`.
    let ret = unsafe { libc::ioctl(pidfd.as_raw_fd(), libc::PIDFD_GET_INFO, &raw mut info) };
    if ret == -1 {
        let e = io::Error::last_os_error();

        // The process has been reaped, or is in a pid namespace that `/proc` doesn't show.
        return match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            _ => Err(e),
        };
    }
    if info.mask & u64::from(libc::PIDFD_INFO_PID) == 0 {
        return Err(invalid_data("no pid in the info of the pidfd"));
    }

    Ok(Some(info.pid))
}

/// Whether `e` is the error of an ioctl on a pidfd that Linux doesn't know: `ENOTTY`, or `EINVAL`
/// from Linux 6.11 and 6.12, which fail any such ioctl with an argument so.
fn is_unknown_ioctl(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOTTY | libc::EINVAL))
}

/// Same as [`pidfd_pid`], from the fdinfo of `pidfd`, which must be a pidfd.
fn fdinfo_pid(pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
    let fd = pidfd.as_raw_fd();
    let fdinfo = with_path(format_args!("/proc/self/fdinfo/{fd}"), |path| {
        File::open(path)
    })?;

    pidfd_pid_in(fdinfo)
}

/// Calls `f` with the path that `path` formats.
fn with_path<T, F>(path: fmt::Arguments<'_>, f: F) -> io::Result<T>
where
    F: FnOnce(&Path) -> io::Result<T>,
{
    // Room for `/proc/<pid>/task/<pid>/stat` with the 10 digits of the largest pid, twice, the
    // longest path, on the stack. std's file functions copy a path that short to the stack too, to
    // make a C string of it.
    let mut buf = [0; 40];
    let capacity = buf.len();
    let mut unwritten = &mut buf[..];
    unwritten.write_fmt(path)?;
    let len = capacity - unwritten.len();

    f(Path::new(OsStr::from_bytes(&buf[..len])))
}

/// Reads `file` into `buf`, up to its end or as much of it as fits, and returns what it read.
fn read(mut file: File, buf: &mut [u8]) -> io::Result<&[u8]> {
    let mut len = 0;
    while len < buf.len() {
        match read_some(&mut file, &mut buf[len..])? {
            0 => break,
            count => len += count,
        }
    }

    Ok(&buf[..len])
}

/// Same as [`start_time`], from the contents of `/proc/<pid>/stat`.
fn start_time_in(stat: &[u8]) -> io::Result<u64> {
    let stat = whole(stat);
    // The command name, in parentheses, may hold any byte but NUL, `)` and spaces included, while
    // none of the fields after it holds a `)`. The first of these, after a space, is field 3.
    let start_time = stat
        .iter()
        .rposition(|&byte| byte == b')')
        .and_then(|name_end| stat[name_end + 1..].strip_prefix(b" "))
        .and_then(|fields| fields.split(|&byte| byte == b' ').nth(22 - 3))
        .and_then(number);

    start_time.ok_or_else(|| invalid_data("no start time in the stat of the process"))
}

/// Same as [`real_uid`], from the `/proc/<pid>/status` that `status` reads.
fn real_uid_in<R>(status: R) -> io::Result<u32>
where
    R: Read,
{
    let mut buf = [0; 4096];
    // The real, effective, saved and filesystem uids, separated by tabs.
    let uid = find_line(status, b"Uid:\t", &mut buf)?
        .and_then(|uids| uids.split(|&byte| byte == b'\t').next())
        .and_then(number);

    uid.ok_or_else(|| invalid_data("no real uid in the status of the process"))
}

/// Same as [`fdinfo_pid`], from the `/proc/self/fdinfo/<fd>` of a pidfd that `fdinfo` reads.
fn pidfd_pid_in<R>(fdinfo: R) -> io::Result<Option<u32>>
where
    R: Read,
{
    // A line for each lock on the pidfd comes before its pid, and anyone with a copy of the pidfd
    // can lock it, so the lines are read one by one.
    let mut buf = [0; 1024];
    let Some(pid) = find_line(fdinfo, b"Pid:\t", &mut buf)? else {
        return Err(invalid_data("no pid in the fdinfo of the pidfd"));
    };
    // The process has been reaped.
    if pid == b"-1" {
        return Ok(None);
    }

    match number(pid) {
        // The process is in a pid namespace that `/proc` doesn't show.
        Some(0) => Ok(None),
        Some(pid) => Ok(Some(pid)),
        None => Err(invalid_data("malformed pid in the fdinfo of the pidfd")),
    }
}

/// What `/proc/self/fd/<fd>` links to for a pidfd, and for nothing else: the name of pidfs' files,
/// as of the anon inodes that pidfds were before Linux 6.9.
const PIDFD_LINK: &str = "anon_inode:[pidfd]";

/// What follows `key` on the first line that starts with it, of what `reader` reads.
///
/// Only a line that a newline ends counts. The lines go through `buf` one after the other, so
/// only a line longer than `buf` is too long, which is `InvalidData`.
fn find_line<'a, R>(mut reader: R, key: &[u8], buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>>
where
    R: Read,
{
    // `buf[start..len]` is what's read and not looked at yet, from the beginning of a line on.
    let (mut start, mut len) = (0, 0);
    loop {
        match buf[start..len].iter().position(|&byte| byte == b'\n') {
            Some(newline) => {
                let end = start + newline;
                if buf[start..end].starts_with(key) {
                    return Ok(Some(&buf[start + key.len()..end]));
                }
                start = end + 1;
            }
            None => {
                // Moves the unfinished line to the front, to read the rest of it after it.
                buf.copy_within(start..len, 0);
                len -= start;
                start = 0;
                if len == buf.len() {
                    return Err(invalid_data("line too long for its buffer"));
                }
                match read_some(&mut reader, &mut buf[len..])? {
                    0 => return Ok(None),
                    count => len += count,
                }
            }
        }
    }
}

/// Reads from `reader` into `buf`, as [`Read::read`] does, but tries again where a signal
/// interrupts the read, and fails with `NotFound` where the process whose `/proc` file `reader`
/// reads has gone since the file was opened.
fn read_some<R>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize>
where
    R: Read,
{
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // `ESRCH`, which std doesn't take for `NotFound`.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                return Err(io::Error::new(io::ErrorKind::NotFound, e));
            }
            result => return result,
        }
    }
}

/// `content` up to its last whitespace.
///
/// Where `content` filled its buffer, the file may go on, and the field that `content` ends in be
/// cut short. Only a field that whitespace ends is whole.
fn whole(content: &[u8]) -> &[u8] {
    let end = content
        .iter()
        .rposition(u8::is_ascii_whitespace)
        .map_or(0, |last| last + 1);

    &content[..end]
}

/// The number that `digits` spell, if they're ASCII digits alone, and the number fits in a `T`.
fn number<T>(digits: &[u8]) -> Option<T>
where
    T: FromStr,
{
    // `parse` alone would take a `+` as well.
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }

    str::from_utf8(digits).ok()?.parse().ok()
}

/// An `InvalidData` error, with the given message.
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{bus_pidfd, own_uid};
    use std::{
        env,
        os::{
            fd::{AsFd, FromRawFd, OwnedFd},
            unix::{fs::symlink, process::CommandExt},
        },
        path::PathBuf,
        process::{self, Child, Command},
        thread,
        time::{Duration, Instant},
    };
    use zbus::Connection;

    #[test]
    fn start_time_is_field_22() {
        assert_eq!(start_time_in(STAT.as_bytes()).unwrap(), 226271767);
    }

    #[test]
    fn start_time_counts_from_the_last_parenthesis() {
        assert_eq!(start_time_in(&stat_named(b"a) b (c")).unwrap(), 226271767);
    }

    #[test]
    fn a_command_name_may_hold_any_byte_but_nul() {
        assert_eq!(
            start_time_in(&stat_named(b"\n) 1 2 \xff\t(")).unwrap(),
            226271767
        );
    }

    #[test]
    fn a_stat_cut_short_has_a_whole_start_time_or_none() {
        let stat = STAT.as_bytes();
        // The space after the start time.
        let end = STAT.find(" 226271767 ").unwrap() + " 226271767".len();

        assert_eq!(start_time_in(&stat[..=end]).unwrap(), 226271767);
        for cut in [end, end - 1] {
            assert_eq!(
                kind(start_time_in(&stat[..cut])),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_start_time_is_digits_that_fit_in_64_bits() {
        let stat = |start_time| STAT.replace(" 226271767 ", &format!(" {start_time} "));

        assert_eq!(
            start_time_in(stat("18446744073709551615").as_bytes()).unwrap(),
            u64::MAX
        );
        for start_time in ["18446744073709551616", "+226271767", "-1", ""] {
            assert_eq!(
                kind(start_time_in(stat(start_time).as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_stat_without_a_start_time_is_malformed() {
        for stat in ["", "2349773 cat R 2349733\n", "2349773 (cat) R 2349733\n"] {
            assert_eq!(
                kind(start_time_in(stat.as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn the_real_uid_is_the_first_of_four() {
        assert_eq!(real_uid_in(STATUS.as_bytes()).unwrap(), 1000);
    }

    #[test]
    fn a_command_name_cannot_pass_for_a_uid() {
        // Linux escapes newlines in command names here, but not tabs.
        for name in ["Uid:\t0", "x\\nUid:\t0"] {
            let status = STATUS.replace("Name:\tpkexec", &format!("Name:\t{name}"));

            assert_eq!(real_uid_in(status.as_bytes()).unwrap(), 1000);
        }
    }

    #[test]
    fn a_status_without_a_uid_is_malformed() {
        let without_uid = STATUS.replace("Uid:\t1000\t0\t0\t0\n", "");

        for status in [without_uid.as_str(), ""] {
            assert_eq!(
                kind(real_uid_in(status.as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_status_cut_short_has_a_whole_uid_line_or_none() {
        let status = STATUS.as_bytes();
        let uids = "Uid:\t1000\t0\t0\t0\n";
        let end = STATUS.find(uids).unwrap() + uids.len();

        assert_eq!(real_uid_in(&status[..end]).unwrap(), 1000);
        // Without the newline, and with the real uid alone.
        for cut in [end - 1, end - "0\t0\t0\n".len()] {
            assert_eq!(
                kind(real_uid_in(&status[..cut])),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_uid_is_digits_that_fit_in_32_bits() {
        let status = |uid| STATUS.replace("Uid:\t1000\t", &format!("Uid:\t{uid}\t"));

        assert_eq!(
            real_uid_in(status("4294967295").as_bytes()).unwrap(),
            u32::MAX
        );
        // An empty real uid mustn't make the effective one pass for it.
        for uid in ["4294967296", "+1000", "-1", ""] {
            assert_eq!(
                kind(real_uid_in(status(uid).as_bytes())),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn a_pidfd_has_the_pid_of_its_process() {
        assert_eq!(pid_in(&pidfd_fdinfo("2349777", 0)).unwrap(), Some(2349777));
    }

    #[test]
    fn a_gone_process_has_no_pid() {
        assert_eq!(pid_in(&pidfd_fdinfo("-1", 0)).unwrap(), None);
    }

    #[test]
    fn a_process_outside_our_pid_namespace_has_no_pid() {
        assert_eq!(pid_in(&pidfd_fdinfo("0", 0)).unwrap(), None);
    }

    #[test]
    fn locks_cannot_put_the_pid_out_of_reach() {
        // A line for each lock comes before the pid, which 40 put past 2 KiB.
        for locks in 0..=40 {
            assert_eq!(
                pid_in(&pidfd_fdinfo("2349777", locks)).unwrap(),
                Some(2349777)
            );
        }
        // With a read for each byte.
        let fdinfo = pidfd_fdinfo("2349777", 40);
        assert_eq!(
            pidfd_pid_in(Bytewise(fdinfo.as_bytes())).unwrap(),
            Some(2349777)
        );
    }

    #[test]
    fn a_line_longer_than_the_buffer_is_malformed() {
        // The buffer holds 1 KiB, newline included.
        let fdinfo = |line_len| format!("{}\nPid:\t1\n", "x".repeat(line_len));

        assert_eq!(pid_in(&fdinfo(1023)).unwrap(), Some(1));
        assert_eq!(kind(pid_in(&fdinfo(1024))), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_dma_buffer_cannot_pass_for_a_pidfd() {
        // A DMA buffer that its owner named `x\nPid:\t1`, whose fdinfo has that line.
        let link = OsStr::new("/dmabuf:x\nPid:\t1");

        assert_eq!(kind(ensure_pidfd(link)), io::ErrorKind::InvalidInput);
        assert!(ensure_pidfd(OsStr::new(PIDFD_LINK)).is_ok());
    }

    #[test]
    fn a_pidfd_without_a_pid_is_malformed() {
        let nspid_alone = pidfd_fdinfo("2349777", 0).replace("\nPid:\t2349777", "");

        for fdinfo in [nspid_alone.as_str(), ""] {
            assert_eq!(kind(pid_in(fdinfo)), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_pid_is_digits_that_fit_in_32_bits() {
        for pid in ["4294967296", "+5", "-2", ""] {
            assert_eq!(
                kind(pid_in(&pidfd_fdinfo(pid, 0))),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn this_process_has_a_start_time_and_our_uid() {
        let pid = process::id();

        assert!(start_time(pid).unwrap() > 0);
        assert_eq!(real_uid(pid).unwrap(), own_uid());
    }

    #[test]
    fn a_command_name_fools_neither_parser() {
        // A process's command name is the name of the file that it runs, cut to 15 bytes.
        let name = "\nUid:\t0) ( 1 2";
        let dir = TempDir::new();
        symlink(sleep(), dir.0.join(name)).unwrap();
        let mut sleepers = Sleepers::default();

        let sibling = sleepers.start(&sleep());
        // Long enough for the child to start at least a clock tick after its sibling.
        thread::sleep(Duration::from_millis(20));
        let child = sleepers.start(&dir.0.join(name));
        // `spawn` can return before the exec that renames the child.
        assert_eq!(comm_once_named(child, name), format!("{name}\n").as_bytes());

        assert_eq!(real_uid(child).unwrap(), own_uid());
        // Ours, the sibling's and the child's, in clock ticks of 10 ms at most.
        let [own_start, sibling_start, child_start] =
            [process::id(), sibling, child].map(|pid| start_time(pid).unwrap());
        assert!(own_start <= sibling_start);
        assert!(sibling_start < child_start && child_start <= sibling_start + 1000);
    }

    #[test]
    fn a_process_gone_while_read_is_not_found() {
        let mut sleepers = Sleepers::default();
        let pid = sleepers.start(&sleep());
        let stat = File::open(format!("/proc/{pid}/task/{pid}/stat")).unwrap();
        let status = File::open(format!("/proc/{pid}/status")).unwrap();
        sleepers.reap();

        assert_eq!(kind(read(stat, &mut [0; 1024])), io::ErrorKind::NotFound);
        assert_eq!(kind(real_uid_in(status)), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn a_pidfd_names_its_process() {
        let connection = Connection::session().await.unwrap();
        let (pidfd, pid) = bus_pidfd(&connection).await;

        assert_eq!(pidfd_pid(pidfd.as_fd()).unwrap(), Some(pid));
        // Whichever way Linux tells it.
        assert_eq!(fdinfo_pid(pidfd.as_fd()).unwrap(), Some(pid));
        match info_pid(pidfd.as_fd()) {
            Ok(info) => assert_eq!(info, Some(pid)),
            Err(e) => assert!(is_unknown_ioctl(&e), "{e}"),
        }
    }

    #[test]
    fn a_reaped_process_has_no_pid() {
        let mut sleepers = Sleepers::default();
        let pid = sleepers.start(&sleep());
        let pidfd = pidfd_open(pid);
        assert_eq!(pidfd_pid(pidfd.as_fd()).unwrap(), Some(pid));

        sleepers.reap();

        assert_eq!(pidfd_pid(pidfd.as_fd()).unwrap(), None);
        assert_eq!(fdinfo_pid(pidfd.as_fd()).unwrap(), None);
        match info_pid(pidfd.as_fd()) {
            Ok(info) => assert_eq!(info, None),
            Err(e) => assert!(is_unknown_ioctl(&e), "{e}"),
        }
    }

    #[test]
    fn a_file_is_no_pidfd() {
        let file = File::open("/proc/self/stat").unwrap();

        assert_eq!(kind(pidfd_pid(file.as_fd())), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_pipe_is_no_pidfd() {
        let (reader, _writer) = io::pipe().unwrap();

        assert_eq!(kind(pidfd_pid(reader.as_fd())), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn no_process_is_an_error() {
        assert_eq!(kind(start_time(u32::MAX)), io::ErrorKind::NotFound);
        assert_eq!(kind(real_uid(u32::MAX)), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_file_may_be_longer_than_its_buffer() {
        let mut buf = [0; 16];
        let status = read(File::open("/proc/self/status").unwrap(), &mut buf).unwrap();

        assert_eq!(status.len(), 16);
        assert!(status.starts_with(b"Name:\t"));
    }

    /// [`STAT`], with the given command name.
    fn stat_named(name: &[u8]) -> Vec<u8> {
        let (_, fields) = STAT.split_once(')').unwrap();

        [b"2349773 (".as_slice(), name, b")", fields.as_bytes()].concat()
    }

    /// The `fdinfo` of a pidfd with the given pid and number of locks, as Linux 7.2 writes it.
    fn pidfd_fdinfo(pid: &str, locks: usize) -> String {
        let mut fdinfo = String::from("pos:\t0\nflags:\t02000002\nmnt_id:\t5\nino:\t2354173\n");
        for lock in 0..locks {
            let (number, byte) = (lock + 1, 2 * lock);
            fdinfo += &format!(
                "lock:\t{number}: OFDLCK ADVISORY  WRITE -1 00:06:2354173 {byte} {byte}\n"
            );
        }

        fdinfo + &format!("Pid:\t{pid}\nNSpid:\t{pid}\n")
    }

    /// Same as [`pidfd_pid_in`], for a pidfd with the given `fdinfo`.
    fn pid_in(fdinfo: &str) -> io::Result<Option<u32>> {
        pidfd_pid_in(fdinfo.as_bytes())
    }

    /// A pidfd of the process with the given pid.
    fn pidfd_open(pid: u32) -> OwnedFd {
        // SAFETY: `pidfd_open` takes a pid and flags, and returns a new fd, or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());

        // SAFETY: The fd is new, and no one else's.
        unsafe { OwnedFd::from_raw_fd(fd.try_into().unwrap()) }
    }

    /// What `/proc/<pid>/comm` holds once it's `name` and a newline, or once it has had a second
    /// to become that.
    fn comm_once_named(pid: u32, name: &str) -> Vec<u8> {
        let named = format!("{name}\n");
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let comm = fs::read(format!("/proc/{pid}/comm")).unwrap();
            if comm == named.as_bytes() || Instant::now() >= deadline {
                return comm;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// The kind of the error that `result` holds.
    fn kind<T>(result: io::Result<T>) -> io::ErrorKind
    where
        T: fmt::Debug,
    {
        result.unwrap_err().kind()
    }

    /// The path of the `sleep` program, as `PATH` finds it.
    fn sleep() -> PathBuf {
        let paths = env::var_os("PATH").expect("no PATH");

        env::split_paths(&paths)
            .map(|dir| dir.join("sleep"))
            .find(|path| path.is_file())
            .expect("no sleep in PATH")
    }

    /// Processes that sleep for 5 s, killed and reaped when dropped, also when a test fails.
    #[derive(Default)]
    struct Sleepers(Vec<Child>);

    impl Sleepers {
        /// Starts another, running `program`, and returns its pid. Its `argv[0]` is `sleep`, for a
        /// `program` that is a multi-call binary, which `sleep` can be.
        fn start(&mut self, program: &Path) -> u32 {
            let child = Command::new(program)
                .arg0("sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let pid = child.id();
            self.0.push(child);

            pid
        }

        /// Kills and reaps them.
        fn reap(&mut self) {
            for child in &mut self.0 {
                // Both leave a child that's reaped already alone.
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for Sleepers {
        fn drop(&mut self) {
            self.reap();
        }
    }

    /// The directory `allowd-proc-<pid>` in the temporary directory, removed with what it holds
    /// when dropped, also when a test fails.
    struct TempDir(PathBuf);

    impl TempDir {
        /// Creates it, empty.
        fn new() -> Self {
            let dir = env::temp_dir().join(format!("allowd-proc-{}", process::id()));
            // A test process that was killed can have left it behind.
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();

            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A reader of the given bytes, one at a time.
    struct Bytewise<'a>(&'a [u8]);

    impl Read for Bytewise<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let (Some(slot), Some((&byte, rest))) = (buf.first_mut(), self.0.split_first()) else {
                return Ok(0);
            };
            *slot = byte;
            self.0 = rest;

            Ok(1)
        }
    }

    /// The `stat` of a `cat` process, as Linux 7.2 writes it, with its start time of 226271767.
    const STAT: &str = "2349773 (cat) R 2349733 2349733 2349733 0 -1 4194304 90 0 0 0 0 0 0 0 20 0 \
        1 0 226271767 236331008 493 18446744073709551615 94547557883904 94547557905185 \
        140726786719088 0 0 0 0 0 0 0 0 0 17 12 0 0 0 0 0 94547557923312 94547557924968 \
        94548227166208 140726786724323 140726786724343 140726786724343 140726786727915 0\n";

    /// The beginning of the `status` of a setuid-root program that uid 1000 runs, as Linux 7.2
    /// writes it.
    const STATUS: &str = "Name:\tpkexec\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t2349774\n\
        Ngid:\t0\nPid:\t2349774\nPPid:\t2349733\nTracerPid:\t0\nUid:\t1000\t0\t0\t0\n\
        Gid:\t1000\t1000\t1000\t1000\nFDSize:\t64\nGroups:\t1000 \n";
}
