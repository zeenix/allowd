//! A fake userdb, for the tests that need users and groups.

use futures_util::Stream;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::PathBuf,
    process,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};
use zlink::{Reply, ReplyError, Server, introspect, tokio::unix};

/// A user of a fake userdb.
#[derive(Clone, Debug, Serialize, introspect::CustomType)]
pub struct UserRecord {
    #[serde(rename = "userName")]
    pub name: &'static str,
    pub uid: u32,
    /// The gid of the user's primary group.
    pub gid: u32,
}

/// A group of a fake userdb.
#[derive(Clone, Debug, Serialize, introspect::CustomType)]
pub struct GroupRecord {
    #[serde(rename = "groupName")]
    pub name: &'static str,
    pub gid: u32,
    /// The names of the users that the group lists as its members.
    pub members: Vec<&'static str>,
}

/// Serves a fake userdb of `users` and `groups` on a socket of its own, from a thread of its own,
/// until the tests end, and returns the socket's path.
///
/// The socket's file name, and so the name of its service, is that of userdbd's multiplexer.
/// The socket stays behind once the tests end, in a directory of the test process's in the
/// system's directory for temporary files.
pub fn serve(users: Vec<UserRecord>, groups: Vec<GroupRecord>) -> PathBuf {
    static SERVED: AtomicUsize = AtomicUsize::new(0);
    let dir = env::temp_dir()
        .join(format!("allowd-tests-{}", process::id()))
        .join(SERVED.fetch_add(1, Ordering::Relaxed).to_string());
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join(SERVICE);
    let (bound, is_bound) = mpsc::channel();
    let userdb = FakeUserdb { users, groups };
    thread::spawn({
        let socket = socket.clone();

        // The server's future isn't `Send`, so it runs on a runtime of its own.
        move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                // An earlier test process with the same pid can have left a socket behind.
                let _ = fs::remove_file(&socket);
                let listener = unix::bind(&socket).unwrap();
                bound.send(()).unwrap();
                Server::new(listener, FakeUserdbService(userdb))
                    .run()
                    .await
                    .unwrap();
            });
        }
    });
    is_bound.recv().unwrap();

    socket
}

/// The service of a fake userdb.
#[derive(zlink::Service)]
struct FakeUserdbService(FakeUserdb);

/// The `io.systemd.UserDatabase` interface of a fake userdb, without what allowd doesn't use.
struct FakeUserdb {
    users: Vec<UserRecord>,
    groups: Vec<GroupRecord>,
}

#[zlink::interface(interface = "io.systemd.UserDatabase", types = [UserRecord, GroupRecord])]
impl FakeUserdb {
    async fn get_user_record(
        &self,
        uid: Option<u32>,
        #[zlink(rename = "userName")] user_name: Option<String>,
        service: String,
    ) -> Result<UserReply, UserdbError> {
        ensure_service(&service)?;
        let user = self.users.iter().find(|user| {
            uid.is_none_or(|uid| user.uid == uid)
                && user_name.as_ref().is_none_or(|name| user.name == name)
        });

        Ok(UserReply {
            record: user.ok_or(UserdbError::NoRecordFound)?.clone(),
            incomplete: false,
        })
    }

    async fn get_group_record(
        &self,
        gid: Option<u32>,
        #[zlink(rename = "groupName")] group_name: Option<String>,
        service: String,
    ) -> Result<GroupReply, UserdbError> {
        ensure_service(&service)?;
        let group = self.groups.iter().find(|group| {
            gid.is_none_or(|gid| group.gid == gid)
                && group_name.as_ref().is_none_or(|name| group.name == name)
        });

        Ok(GroupReply {
            record: group.ok_or(UserdbError::NoRecordFound)?.clone(),
            incomplete: false,
        })
    }

    /// The members that the groups list, of the group named `group_name` alone if there's one.
    /// A group without members has no memberships, and so has one that doesn't exist.
    #[zlink(more)]
    async fn get_memberships(
        &self,
        more: bool,
        #[zlink(rename = "userName")] user_name: Option<String>,
        #[zlink(rename = "groupName")] group_name: Option<String>,
        service: String,
    ) -> impl Stream<Item = Result<Reply<Membership>, UserdbError>> + Unpin {
        let memberships: Vec<_> = match ensure_service(&service) {
            Ok(()) => self
                .groups
                .iter()
                .filter(|group| group_name.as_ref().is_none_or(|name| group.name == name))
                .flat_map(|group| {
                    group.members.iter().map(|member| Membership {
                        user_name: member.to_string(),
                        group_name: group.name.to_owned(),
                    })
                })
                .filter(|membership| {
                    user_name
                        .as_ref()
                        .is_none_or(|name| &membership.user_name == name)
                })
                .collect(),
            Err(e) => return futures_util::stream::iter(vec![Err(e)]),
        };
        if memberships.is_empty() {
            return futures_util::stream::iter(vec![Err(UserdbError::NoRecordFound)]);
        }
        // Without `more`, the first membership alone.
        let count = if more { memberships.len() } else { 1 };
        let replies = memberships
            .into_iter()
            .take(count)
            .enumerate()
            .map(|(index, membership)| {
                Ok(Reply::new(Some(membership)).set_continues(Some(index + 1 < count)))
            })
            .collect::<Vec<_>>();

        futures_util::stream::iter(replies)
    }
}

/// The reply to `GetUserRecord`.
#[derive(Debug, Serialize, introspect::Type)]
struct UserReply {
    record: UserRecord,
    incomplete: bool,
}

/// The reply to `GetGroupRecord`.
#[derive(Debug, Serialize, introspect::Type)]
struct GroupReply {
    record: GroupRecord,
    incomplete: bool,
}

/// A reply to `GetMemberships`: a user that is a member of a group.
#[derive(Clone, Debug, Serialize, Deserialize, introspect::Type)]
struct Membership {
    #[serde(rename = "userName")]
    user_name: String,
    #[serde(rename = "groupName")]
    group_name: String,
}

/// The errors of the `io.systemd.UserDatabase` interface that a fake userdb replies with.
#[derive(Debug, Clone, ReplyError, introspect::ReplyError)]
#[zlink(interface = "io.systemd.UserDatabase")]
enum UserdbError {
    NoRecordFound,
    BadService,
}

/// Fails, as userdbd does, unless a call names the service that it reaches.
fn ensure_service(service: &str) -> Result<(), UserdbError> {
    if service != SERVICE {
        return Err(UserdbError::BadService);
    }

    Ok(())
}

/// The name of a fake userdb's service, and of its socket.
const SERVICE: &str = "io.systemd.Multiplexer";
