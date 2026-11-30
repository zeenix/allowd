//! The hard-coded rules that decide whether a subject is authorized.
//!
//! Root is authorized, unless the caller asks to always check. Everyone else must authenticate as
//! an administrator, as polkit's default rules have it: a member of the `wheel` group, or of the
//! `sudo` group where there's no `wheel` group, and root where the group has no members.

use crate::userdb::{self, Userdb};
use std::{io, path::Path, sync::Once};
use zbus_polkit::policykit1::CheckAuthorizationFlags;

/// The outcome of the rules for a subject.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The subject is authorized as is.
    Authorized,
    /// The subject must authenticate as an administrator.
    AdministratorAuthentication,
}

/// The verdict for the subject with the given user ID.
///
/// `root` is the user ID of the superuser. It's authorized, unless `flags` contain `ALWAYS_CHECK`.
pub fn verdict(subject_uid: u32, root: u32, flags: CheckAuthorizationFlags) -> Verdict {
    if subject_uid == root && !flags.contains(CheckAuthorizationFlags::ALWAYS_CHECK) {
        Verdict::Authorized
    } else {
        Verdict::AdministratorAuthentication
    }
}

/// The uids of the administrators that the subject of the user with `subject_uid` may authenticate
/// as, as userdb at `userdb` tells them.
///
/// As polkit has it, these are the members of the administrators' group (see [`ADMIN_GROUPS`]) but
/// root, with the subject's user first where the group is its primary group, unless it's root;
/// root, where they're none. Root, too, where userdb doesn't run, with a warning the first time.
pub async fn administrators(userdb: &Path, subject_uid: u32) -> Result<Vec<u32>, userdb::Error> {
    let mut userdb = match Userdb::connect(userdb).await {
        Ok(userdb) => userdb,
        Err(e) if is_not_running(&e) => {
            static WARNED: Once = Once::new();
            WARNED.call_once(|| {
                eprintln!(
                    "allowd: systemd-userdbd isn't running ({e}), so only root can authenticate \
                     as an administrator"
                );
            });

            return Ok(vec![ROOT]);
        }
        Err(e) => return Err(e),
    };
    let mut uids = Vec::new();
    if let Some((name, gid)) = admin_group(&mut userdb).await? {
        if subject_uid != ROOT {
            let user = userdb.user_by_uid(subject_uid).await?;
            if user.is_some_and(|user| user.gid() == gid) {
                uids.push(subject_uid);
            }
        }
        for member in userdb.members(name).await? {
            if member == "root" {
                continue;
            }
            // A member that isn't a user is skipped, as polkit skips it.
            let Some(user) = userdb.user_by_name(&member).await? else {
                continue;
            };
            if !uids.contains(&user.uid) {
                uids.push(user.uid);
            }
        }
    }
    if uids.is_empty() {
        uids.push(ROOT);
    }

    Ok(uids)
}

/// The name and gid of the administrators' group, the first of [`ADMIN_GROUPS`] that there is.
async fn admin_group(userdb: &mut Userdb) -> Result<Option<(&'static str, u32)>, userdb::Error> {
    for name in ADMIN_GROUPS {
        if let Some(group) = userdb.group_by_name(name).await? {
            return Ok(Some((name, group.gid)));
        }
    }

    Ok(None)
}

/// The names of the groups that may be the administrators' group, in order: polkit's, as it's
/// built for most distributions, then as it's built for Debian and its derivatives.
const ADMIN_GROUPS: [&str; 2] = ["wheel", "sudo"];

/// Whether `e` is the error of a connection to userdb where it doesn't run.
fn is_not_running(e: &userdb::Error) -> bool {
    let userdb::Error::Call(zlink::Error::Io(e)) = e else {
        return false;
    };

    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}

/// The uid of root.
const ROOT: u32 = 0;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fake_userdb::{self, GroupRecord, UserRecord};
    use std::env;

    #[test]
    fn root_is_authorized() {
        assert_eq!(
            verdict(0, 0, CheckAuthorizationFlags::empty()),
            Verdict::Authorized
        );
    }

    #[test]
    fn root_is_checked_when_asked_to() {
        assert_eq!(
            verdict(0, 0, CheckAuthorizationFlags::ALWAYS_CHECK),
            Verdict::AdministratorAuthentication
        );
    }

    #[test]
    fn everyone_else_authenticates_as_an_administrator() {
        assert_eq!(
            verdict(1000, 0, CheckAuthorizationFlags::empty()),
            Verdict::AdministratorAuthentication
        );
    }

    #[tokio::test]
    async fn administrators_are_the_admin_groups_members() {
        let userdb = fake_userdb::serve(users(), vec![wheel(&["bob", "alice"]), sudo(&["carol"])]);

        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [BOB, ALICE]);
    }

    #[tokio::test]
    async fn sudo_counts_only_without_wheel() {
        let userdb = fake_userdb::serve(users(), vec![sudo(&["carol"])]);
        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [CAROL]);

        let userdb = fake_userdb::serve(users(), vec![wheel(&[]), sudo(&["carol"])]);
        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [0]);
    }

    #[tokio::test]
    async fn root_counts_only_without_other_administrators() {
        let cases = [
            vec![],
            vec![wheel(&[])],
            // Root, and those who aren't users, don't count as members.
            vec![wheel(&["root", "mallory"])],
        ];

        for groups in cases {
            let userdb = fake_userdb::serve(users(), groups);

            assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [0]);
        }
    }

    #[tokio::test]
    async fn the_subjects_user_comes_first_where_the_group_is_its_primary_one() {
        // Dave's primary group is `wheel`, which lists Bob alone, and Dave too in the second case.
        for members in [&["bob"][..], &["bob", "dave"]] {
            let userdb = fake_userdb::serve(users(), vec![wheel(members)]);

            assert_eq!(administrators(&userdb, DAVE).await.unwrap(), [DAVE, BOB]);
        }
        // But not for another subject.
        let userdb = fake_userdb::serve(users(), vec![wheel(&["bob"])]);
        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [BOB]);
    }

    #[tokio::test]
    async fn root_does_not_count_as_a_member_by_its_primary_group() {
        let mut users = users();
        users.push(UserRecord {
            name: "root",
            uid: 0,
            gid: WHEEL,
        });
        let userdb = fake_userdb::serve(users, vec![wheel(&["bob"])]);

        assert_eq!(administrators(&userdb, 0).await.unwrap(), [BOB]);
    }

    #[tokio::test]
    async fn root_alone_is_an_administrator_without_userdb() {
        let userdb = env::temp_dir().join("allowd-no-such-dir/io.systemd.Multiplexer");

        assert_eq!(administrators(&userdb, ALICE).await.unwrap(), [0]);
    }

    /// The users of the fake userdbs: Alice, Bob, Carol, and Dave, whose primary group is `wheel`.
    fn users() -> Vec<UserRecord> {
        let user = |name, uid, gid| UserRecord { name, uid, gid };

        vec![
            user("alice", ALICE, USERS),
            user("bob", BOB, USERS),
            user("carol", CAROL, USERS),
            user("dave", DAVE, WHEEL),
        ]
    }

    /// The `wheel` group, with `members`.
    fn wheel(members: &[&'static str]) -> GroupRecord {
        GroupRecord {
            name: "wheel",
            gid: WHEEL,
            members: members.to_vec(),
        }
    }

    /// The `sudo` group, with `members`.
    fn sudo(members: &[&'static str]) -> GroupRecord {
        GroupRecord {
            name: "sudo",
            gid: 27,
            members: members.to_vec(),
        }
    }

    // The uids differ from the gids, so that a uid is told from a gid.
    const ALICE: u32 = 1000;
    const BOB: u32 = 1001;
    const CAROL: u32 = 1002;
    const DAVE: u32 = 1003;
    const USERS: u32 = 100;
    const WHEEL: u32 = 10;
}
