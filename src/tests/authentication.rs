//! Tests of authentication through agents: which agent is asked, what it's asked, the responses
//! that polkit's helper makes, and what the checks come to.
//!
//! The test process plays every part: the caller of the checks, the agents, and the helper, which
//! responds from a connection of its own, as root where the authority trusts the test's uid as
//! root. A round trip checks the test's own process with `ALWAYS_CHECK`, as root would be
//! authorized outright otherwise.

use super::{OTHER_UID, Root, Setup, bus_name_subject, bus_pidfd, own_uid};
use crate::{proc, rules};
use std::{
    collections::HashMap,
    fmt::Debug,
    future::{Future, pending, poll_fn},
    mem,
    pin::{Pin, pin},
    process::{self, Command},
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};
use zbus::{
    Connection, MatchRule, MessageStream, Str, Variant,
    export::futures_core::Stream,
    message::{Flags, Type},
};
use zbus_polkit::policykit1::{
    AuthorityProxy, AuthorizationResult, CheckAuthorizationFlags, Error, Identity, Subject,
    agent::{Agent, Handler, Request},
};

#[tokio::test]
async fn a_session_agent_authenticates() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(authorized()));
    assert_eq!(agent.responses(), [Ok(())]);
    let requests = agent.requests();
    let [request] = requests.as_slice() else {
        panic!("expected a request, got {requests:?}");
    };
    assert_eq!(request.action_id, ACTION_ID);
    assert_eq!(
        request.message,
        "Authentication is required for org.freedesktop.policykit.exec"
    );
    assert_eq!(request.icon_name, "");
    // The administrators, as users: root alone, for the fake userdb.
    let identities: Vec<_> = rules::administrators(&setup.userdb, own_uid())
        .await
        .unwrap()
        .into_iter()
        .map(Identity::new_for_unix_user)
        .collect();
    assert!(identities.contains(&Identity::new_for_unix_user(0)));
    assert_eq!(request.identities, identities);
    // The test process is both the caller and the subject.
    let pid = process::id().to_string();
    let details = HashMap::from([
        ("polkit.caller-pid".into(), pid.as_str().into()),
        ("polkit.subject-pid".into(), pid.as_str().into()),
    ]);
    assert_eq!(request.details, details);
}

#[tokio::test]
async fn a_process_agent_comes_before_the_session_agent() {
    let setup = Setup::new(Root::Me).await;
    let replies = || vec![respond(Method::Response2)];
    let process =
        TestAgent::register(&setup, &setup.client, AGENT, &own_process(), replies()).await;
    let session =
        TestAgent::register(&setup, &setup.client, OTHER, &own_session(), replies()).await;

    // The test's process, as itself and as the process of the client's connection.
    for subject in [own_process(), bus_name_subject(&setup.client)] {
        let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

        assert_eq!(result, Ok(authorized()), "{}", subject.kind());
    }
    assert_eq!((process.requests().len(), session.requests().len()), (2, 0));
    // A session has no process, so its own agent is asked.
    let result = check_with(&setup, ACTION_ID, &own_session(), &[], FLAGS).await;
    assert_eq!(result, Ok(authorized()));
    assert_eq!((process.requests().len(), session.requests().len()), (2, 1));
}

#[tokio::test]
async fn a_fallback_agent_comes_after_it() {
    let setup = Setup::new(Root::Me).await;
    let replies = || vec![respond(Method::Response2)];
    let fallback = TestAgent::register_fallback(&setup, AGENT, &own_process(), replies()).await;
    let session =
        TestAgent::register(&setup, &setup.client, OTHER, &own_session(), replies()).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(authorized()));
    assert_eq!(
        (fallback.requests().len(), session.requests().len()),
        (0, 1)
    );
    // Without the session's agent, the fallback agent is asked.
    setup
        .proxy()
        .await
        .unregister_authentication_agent(&own_session(), OTHER)
        .await
        .unwrap();
    assert_eq!(check(&setup).await, Ok(authorized()));
    assert_eq!(
        (fallback.requests().len(), session.requests().len()),
        (1, 1)
    );
}

#[tokio::test]
async fn without_a_session_the_fallback_agent_is_asked() {
    let setup = Setup::new(Root::Me).await;
    let subject = other_users_process(&setup).await;
    // Registered by root, for that subject's user.
    let replies = vec![Reply {
        responses: vec![Response {
            uid: OTHER_UID,
            ..response(Method::Response2)
        }],
        answer: Answer::Done,
    }];
    let agent = TestAgent::register_fallback(&setup, AGENT, &subject, replies).await;

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(result, Ok(authorized()));
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn a_process_outside_sessions_has_the_agent_of_its_users_display() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    // The bus's process, of the test's user, which no session of the fake logind holds.
    let (pidfd, pid) = bus_pidfd(&setup.client).await;
    let subject = Subject::new_for_owner(pidfd, own_uid().cast_signed());

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(result, Ok(authorized()));
    let request = &agent.requests()[0];
    assert_eq!(
        request.details["polkit.subject-pid"],
        pid.to_string().as_str()
    );
}

#[tokio::test]
async fn another_sessions_agent_is_not_asked() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    // Another user's session, which has no agent.
    let subject = Subject::new_for_unix_session("c2");

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(result, Ok(challenge()));
    assert!(agent.requests().is_empty());
}

#[tokio::test]
async fn a_subject_that_goes_as_its_session_is_looked_up_fails() {
    let setup = Setup::new(Root::Me).await;
    // Registered first, as registering for a session looks the caller's session up too.
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let child = Child::sleep();
    let pid = child.pid();
    let subject = Subject::new_for_pid(pid, None, Some(own_uid().cast_signed())).unwrap();
    // It goes while logind looks its pid up, which any process could have after that.
    setup.logind_stall.arm(async move { child.end() });

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(
        result,
        Err(failed(&format!("Process with PID {pid} not found")))
    );
    assert!(agent.requests().is_empty());
}

#[tokio::test]
async fn a_subject_that_goes_as_no_session_is_found_for_it_fails() {
    let setup = Setup::new(Root::Me).await;
    let child = Child::sleep();
    let pid = child.pid();
    // Passed with the uid of a user without a display session, so that no session is found for
    // it, and it's down to its fallback agent.
    let subject = Subject::new_for_pid(pid, None, Some(OTHER_UID.cast_signed())).unwrap();
    let replies = vec![Reply {
        responses: vec![Response {
            uid: OTHER_UID,
            ..response(Method::Response2)
        }],
        answer: Answer::Done,
    }];
    let agent = TestAgent::register_fallback(&setup, AGENT, &subject, replies).await;
    setup.logind_stall.arm(async move { child.end() });

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(
        result,
        Err(failed(&format!("Process with PID {pid} not found")))
    );
    assert!(agent.requests().is_empty());
}

#[tokio::test]
async fn an_agent_that_unregisters_once_picked_is_not_asked() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register_fallback(&setup, AGENT, &own_process(), replies).await;
    // The fallback agent is picked before the subject's session is looked up, and unregisters
    // during the lookup.
    let proxy = setup.proxy_on(&setup.client).await;
    setup.logind_stall.arm(async move {
        proxy
            .unregister_authentication_agent(&own_process(), AGENT)
            .await
            .unwrap();
    });

    let result = check(&setup).await;

    assert_eq!(result, Ok(challenge()));
    assert!(agent.requests().is_empty());
}

#[tokio::test]
async fn each_response_method_authenticates() {
    let setup = Setup::new(Root::Me).await;
    let replies = METHODS.map(respond).into();
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    for method in METHODS {
        let result = check(&setup).await;

        assert_eq!(result, Ok(authorized()), "{method:?}");
    }
    assert_eq!(agent.responses(), [Ok(()), Ok(()), Ok(())]);
}

#[tokio::test]
async fn the_agents_process_may_come_by_its_pid() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response3(AgentProcess::Pid))];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(authorized()));
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn the_agents_process_must_still_be_there() {
    let setup = Setup::new(Root::Me).await;
    let processes = [
        AgentProcess::Gone,
        AgentProcess::Replaced,
        AgentProcess::Session,
    ];
    let replies = vec![Reply {
        responses: processes
            .map(|process| response(Method::Response3(process)))
            .into(),
        answer: Answer::Done,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(unauthorized()));
    let pid = process::id();
    assert_eq!(
        agent.responses(),
        [
            Err(failed(&format!("Process with PID {} not found", u32::MAX))),
            Err(failed(&format!("process with PID {pid} has been replaced"))),
            // polkitd's error, for a subject that isn't a process.
            Err(failed(
                "Subject's PIDFD '-1' for PID '0' is no longer valid."
            )),
        ]
    );
}

#[tokio::test]
async fn a_dismissed_authentication_says_so() {
    let setup = Setup::new(Root::Me).await;
    // Even after a response that is accepted.
    let replies = vec![Reply {
        responses: vec![response(Method::Response2)],
        answer: Answer::Dismissed,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(dismissed()));
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn a_failed_authentication_is_not_authorized() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![
        // Another error than a dismissal, even after a response that is accepted.
        Reply {
            responses: vec![response(Method::Response2)],
            answer: Answer::Failed,
        },
        // Success, without a response.
        Reply {
            responses: Vec::new(),
            answer: Answer::Done,
        },
    ];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    for answer in ["failed", "done without a response"] {
        let result = check(&setup).await;

        assert_eq!(result, Ok(unauthorized()), "{answer}");
    }
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn only_root_responds() {
    let setup = Setup::new(Root::Nobody).await;
    let mut responses = METHODS.map(response).to_vec();
    // Before the cookie is looked at.
    responses.push(Response {
        cookie: |_| String::new(),
        ..response(Method::Response2)
    });
    let replies = vec![Reply {
        responses,
        answer: Answer::Done,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    // The test's process, which isn't root's, so it has to authenticate without being asked to.
    let flags = CheckAuthorizationFlags::ALLOW_USER_INTERACTION;

    let result = check_with(&setup, ACTION_ID, &own_process(), &[], flags).await;

    assert_eq!(result, Ok(unauthorized()));
    let refused = || {
        Err(failed(
            "Only uid 0 may invoke this method. This incident has been logged.",
        ))
    };
    assert_eq!(
        agent.responses(),
        [refused(), refused(), refused(), refused()]
    );
    // Before the agent's process is looked at, too: this one has gone.
    let gone = Subject::new_for_pid(u32::MAX, Some(1), Some(own_uid().cast_signed())).unwrap();
    let result = setup
        .proxy()
        .await
        .authentication_agent_response3("cookie", &Identity::new_for_unix_user(0), &gone)
        .await
        .map_err(Error::from);
    assert_eq!(result, refused());
}

#[tokio::test]
async fn an_unknown_cookie_is_refused() {
    let setup = Setup::new(Root::Me).await;
    let cookies: [fn(&str) -> String; 4] = [
        |_| String::new(),
        |cookie| cookie[..cookie.len() - 1].to_owned(),
        |cookie| format!("{cookie}0"),
        // The last digit changed.
        |cookie| {
            let (digits, last) = cookie.split_at(cookie.len() - 1);
            let other = if last == "0" { "1" } else { "0" };

            format!("{digits}{other}")
        },
    ];
    let responses = cookies.map(|cookie| Response {
        cookie,
        ..response(Method::Response2)
    });
    let replies = vec![Reply {
        responses: responses.into(),
        answer: Answer::Done,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(unauthorized()));
    let refused = || Err(failed(NO_SESSION));
    assert_eq!(
        agent.responses(),
        [refused(), refused(), refused(), refused()]
    );
}

#[tokio::test]
async fn a_wrong_uid_is_refused() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![Reply {
        responses: vec![
            Response {
                uid: OTHER_UID,
                ..response(Method::Response2)
            },
            // The uid is the helper's word, whichever process it passes with it.
            Response {
                uid: OTHER_UID,
                ..response(Method::Response3(AgentProcess::Pidfd))
            },
            // Whatever the identity: the uid is checked first.
            Response {
                uid: OTHER_UID,
                identity: Identity::new_for_unix_group(0),
                ..response(Method::Response2)
            },
        ],
        answer: Answer::Done,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(unauthorized()));
    let refused = || Err(failed(NO_SESSION));
    assert_eq!(agent.responses(), [refused(), refused(), refused()]);
}

#[tokio::test]
async fn the_uid_of_root_is_no_wildcard() {
    let setup = Setup::new(Root::Me).await;
    // The agent of a user other than root, whichever user the test is.
    let subject = other_users_process(&setup).await;
    let methods = [Method::Response2, Method::Response3(AgentProcess::Pidfd)];
    let replies = vec![Reply {
        responses: methods
            .map(|method| Response {
                uid: 0,
                ..response(method)
            })
            .into(),
        answer: Answer::Done,
    }];
    let agent = TestAgent::register_fallback(&setup, AGENT, &subject, replies).await;

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(result, Ok(unauthorized()));
    let refused = || Err(failed(NO_SESSION));
    assert_eq!(agent.responses(), [refused(), refused()]);
}

#[tokio::test]
async fn a_wrong_identity_is_refused() {
    let setup = Setup::new(Root::Me).await;
    let administrators = rules::administrators(&setup.userdb, own_uid())
        .await
        .unwrap();
    let outsider = (1..).find(|uid| !administrators.contains(uid)).unwrap();
    // A user who isn't an administrator, and a group with root's number, by each method.
    let mut responses = vec![Response {
        identity: Identity::new_for_unix_user(outsider),
        ..response(Method::Response2)
    }];
    responses.extend(METHODS.map(|method| Response {
        identity: Identity::new_for_unix_group(0),
        ..response(method)
    }));
    let replies = vec![Reply {
        responses,
        answer: Answer::Done,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;

    let result = check(&setup).await;

    assert_eq!(result, Ok(unauthorized()));
    let refused = || Err(failed(WRONG_IDENTITY));
    assert_eq!(
        agent.responses(),
        [refused(), refused(), refused(), refused()]
    );
}

#[tokio::test]
async fn the_subjects_own_user_is_not_offered() {
    let setup = Setup::new(Root::Me).await;
    // A user who isn't an administrator, with an agent of their own.
    let administrators = rules::administrators(&setup.userdb, OTHER_UID)
        .await
        .unwrap();
    assert!(!administrators.contains(&OTHER_UID));
    let subject = other_users_process(&setup).await;
    let replies = vec![Reply {
        responses: vec![Response {
            uid: OTHER_UID,
            identity: Identity::new_for_unix_user(OTHER_UID),
            ..response(Method::Response2)
        }],
        answer: Answer::Done,
    }];
    let agent = TestAgent::register_fallback(&setup, AGENT, &subject, replies).await;

    let result = check_with(&setup, ACTION_ID, &subject, &[], FLAGS).await;

    assert_eq!(result, Ok(unauthorized()));
    assert_eq!(agent.responses(), [Err(failed(WRONG_IDENTITY))]);
    let user = Identity::new_for_unix_user(OTHER_UID);
    assert!(!agent.requests()[0].identities.contains(&user));
}

#[tokio::test]
async fn a_late_response_is_refused() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    assert_eq!(check(&setup).await, Ok(authorized()));
    let cookie = agent.requests()[0].cookie.clone();

    let result = setup
        .proxy()
        .await
        .authentication_agent_response2(own_uid(), &cookie, &Identity::new_for_unix_user(0))
        .await
        .map_err(Error::from);

    assert_eq!(result, Err(failed(NO_SESSION)));
}

#[tokio::test]
async fn concurrent_authentications_keep_to_their_cookies() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![
        // The first waits until the second has been answered, and then succeeds, without a
        // response of its own.
        Reply {
            responses: Vec::new(),
            answer: Answer::DoneOnRelease,
        },
        respond(Method::Response2),
    ];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let subject = own_process();
    let mut first = pin!(check_with(&setup, ACTION_ID, &subject, &[], FLAGS));
    while_checking(first.as_mut(), agent.asked(1)).await;

    let second = check_with(&setup, OTHER_ACTION_ID, &subject, &[], FLAGS).await;
    agent.release();
    let first = first.await;

    assert_eq!(second, Ok(authorized()));
    assert_eq!(first, Ok(unauthorized()));
    let requests = agent.requests();
    let action_ids: Vec<_> = requests.iter().map(|request| &*request.action_id).collect();
    assert_eq!(action_ids, [ACTION_ID, OTHER_ACTION_ID]);
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn polkit_message_is_expanded() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let details = [("polkit.message", "Run $(program)"), ("program", "id")];

    let result = check_with(&setup, ACTION_ID, &own_process(), &details, FLAGS).await;

    // The result has the check's details too, as from polkitd.
    let mut authorized = authorized();
    authorized
        .details
        .extend(details.map(|(key, value)| (key.into(), value.into())));
    assert_eq!(result, Ok(authorized));
    let request = &agent.requests()[0];
    assert_eq!(request.message, "Run id");
    // The agent gets none of the details that the caller passes, as from polkitd.
    let mut keys: Vec<_> = request.details.keys().map(|key| &**key).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["polkit.caller-pid", "polkit.subject-pid"]);
}

#[tokio::test]
async fn polkit_icon_name_is_the_icon() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let details = [("polkit.icon_name", "utilities-terminal")];

    let result = check_with(&setup, ACTION_ID, &own_process(), &details, FLAGS).await;

    let mut authorized = authorized();
    authorized
        .details
        .extend(details.map(|(key, value)| (key.into(), value.into())));
    assert_eq!(result, Ok(authorized));
    assert_eq!(agent.requests()[0].icon_name, "utilities-terminal");
}

#[tokio::test]
async fn an_action_id_that_polkit_cannot_have_is_refused() {
    // Text for the agent's dialog, which only root may pass in the details.
    let action_id = "updates.\n\nEnter your password to install 42 security updates";
    let refused = || Err(failed(&format!("Action {action_id} is not registered")));
    let user = Setup::new(Root::Nobody).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&user, &user.client, AGENT, &own_session(), replies).await;
    let flags = CheckAuthorizationFlags::ALLOW_USER_INTERACTION;

    let result = check_with(&user, action_id, &own_process(), &[], flags).await;

    assert_eq!(result, refused());
    assert!(agent.requests().is_empty());
    // Who may check for the subject is checked first.
    let others = Subject::new_for_unix_session("c2");
    let result = check_with(&user, action_id, &others, &[], flags).await;
    assert!(matches!(result, Err(Error::NotAuthorized(_))), "{result:?}");
    // And root's own process, which would be authorized outright, is refused too.
    let root = Setup::new(Root::Me).await;
    let flags = CheckAuthorizationFlags::empty();
    assert_eq!(
        check_with(&root, action_id, &own_process(), &[], flags).await,
        refused()
    );
}

#[tokio::test]
async fn without_interaction_the_agent_is_not_asked() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![respond(Method::Response2)];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    let flags = CheckAuthorizationFlags::ALWAYS_CHECK;

    let result = check_with(&setup, ACTION_ID, &own_process(), &[], flags).await;

    assert_eq!(result, Ok(challenge()));
    assert!(agent.requests().is_empty());
}

#[tokio::test]
async fn unregistering_an_agent_cancels_its_authentications() {
    let setup = Setup::new(Root::Me).await;
    let replies = vec![Reply {
        responses: Vec::new(),
        answer: Answer::Never,
    }];
    let agent = TestAgent::register(&setup, &setup.client, AGENT, &own_session(), replies).await;
    // The cancellations, as they reach the agent's connection.
    let rule = MatchRule::builder()
        .msg_type(Type::MethodCall)
        .member("CancelAuthentication")
        .build()
        .unwrap();
    let cancellations = MessageStream::for_match_rule(rule, &setup.client, None);
    let mut cancellations = pin!(cancellations.await.unwrap());
    let mut check = pin!(check(&setup));
    while_checking(check.as_mut(), agent.asked(1)).await;

    setup
        .proxy()
        .await
        .unregister_authentication_agent(&own_session(), AGENT)
        .await
        .unwrap();

    // Sent before the reply, which came after it, so it's there already. For the request's
    // cookie, and expecting no answer: an agent that unregisters with a blocking call can't
    // answer before that call returns.
    let cancellation = next_now(cancellations.as_mut())
        .expect("no cancellation came before the reply")
        .unwrap();
    let body = cancellation.body();
    assert_eq!(
        agent.requests()[0].cookie,
        body.deserialize::<&str>().unwrap()
    );
    let flags = cancellation.primary_header().flags();
    assert!(flags.contains(Flags::NO_REPLY_EXPECTED), "{flags:?}");
    // The agent answers it with `Cancelled`, as for a dismissal.
    assert_eq!(check.await, Ok(dismissed()));
}

#[tokio::test]
async fn an_unregistered_agents_authentications_end() {
    let setup = Setup::new(Root::Me).await;
    // An agent that ignores the cancellation, and succeeds after a response that is accepted.
    let replies = vec![Reply {
        responses: vec![response(Method::Response2)],
        answer: Answer::DoneOnRelease,
    }];
    let agent = TestAgent::register_deaf(&setup, AGENT, &own_session(), replies).await;
    let mut check = pin!(check(&setup));
    while_checking(check.as_mut(), agent.responded(1)).await;
    let proxy = setup.proxy().await;

    proxy
        .unregister_authentication_agent(&own_session(), AGENT)
        .await
        .unwrap();

    // Its authentication takes no more responses, and doesn't succeed, though it took one before
    // and its agent then says that it did.
    let cookie = agent.requests()[0].cookie.clone();
    let result = proxy
        .authentication_agent_response2(own_uid(), &cookie, &Identity::new_for_unix_user(0))
        .await
        .map_err(Error::from);
    assert_eq!(result, Err(failed(NO_SESSION)));
    agent.release();
    assert_eq!(check.await, Ok(unauthorized()));
    assert_eq!(agent.responses(), [Ok(())]);
}

#[tokio::test]
async fn an_agent_that_leaves_the_bus_fails_its_authentications() {
    let setup = Setup::new(Root::Me).await;
    let leaving = setup.connect().await;
    let replies = vec![Reply {
        responses: Vec::new(),
        answer: Answer::Never,
    }];
    let agent = TestAgent::register(&setup, &leaving, AGENT, &own_session(), replies).await;
    let mut check = pin!(check(&setup));
    while_checking(check.as_mut(), agent.asked(1)).await;

    leaving.close().await.unwrap();

    // The bus answers the call for the agent.
    assert_eq!(check.await, Ok(unauthorized()));
}

/// An authentication agent that records the requests that it gets, and answers each as the test
/// tells it to.
struct TestAgent {
    /// What it does with its requests, in their order: the last reply for any after them.
    replies: Vec<Reply>,
    /// The authority, as polkit's helper reaches it: on a connection of the helper's own, as the
    /// agent's connection holds the agent.
    helper: AuthorityProxy<'static>,
    state: Mutex<State>,
}

impl TestAgent {
    /// Serves an agent that answers its requests with `replies` at `path` of `connection`, and
    /// registers it from there for `subject`.
    async fn register(
        setup: &Setup,
        connection: &Connection,
        path: &str,
        subject: &Subject<'_>,
        replies: Vec<Reply>,
    ) -> Arc<Self> {
        Self::serve(setup, connection, path, subject, Kind::Plain, replies).await
    }

    /// Same as [`TestAgent::register`], on the setup's client, for a fallback agent.
    async fn register_fallback(
        setup: &Setup,
        path: &str,
        subject: &Subject<'_>,
        replies: Vec<Reply>,
    ) -> Arc<Self> {
        Self::serve(setup, &setup.client, path, subject, Kind::Fallback, replies).await
    }

    /// Same as [`TestAgent::register`], on the setup's client, for an agent that ignores
    /// `CancelAuthentication`.
    async fn register_deaf(
        setup: &Setup,
        path: &str,
        subject: &Subject<'_>,
        replies: Vec<Reply>,
    ) -> Arc<Self> {
        Self::serve(setup, &setup.client, path, subject, Kind::Deaf, replies).await
    }

    /// The requests that it has had.
    fn requests(&self) -> Vec<Request<'static>> {
        self.lock().requests.clone()
    }

    /// Takes the outcomes of the responses that it has made.
    fn responses(&self) -> Vec<Result<(), Error>> {
        mem::take(&mut self.lock().responses)
    }

    /// Waits until it has had `count` requests.
    async fn asked(&self, count: usize) {
        self.until(|state| state.requests.len() >= count).await;
    }

    /// Waits until it has made `count` responses, of those not taken yet.
    async fn responded(&self, count: usize) {
        self.until(|state| state.responses.len() >= count).await;
    }

    /// Releases the requests that wait for it.
    fn release(&self) {
        let wakers = {
            let mut state = self.lock();
            state.released = true;

            mem::take(&mut state.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    /// Same as [`TestAgent::register`], as an agent of `kind`.
    async fn serve(
        setup: &Setup,
        connection: &Connection,
        path: &str,
        subject: &Subject<'_>,
        kind: Kind,
        replies: Vec<Reply>,
    ) -> Arc<Self> {
        let agent = Arc::new(Self {
            replies,
            helper: setup.proxy_on(&setup.connect().await).await,
            state: Mutex::default(),
        });
        let object_server = connection.object_server();
        // An interface handed back is one that was served at the path already.
        let taken = match kind {
            Kind::Plain | Kind::Fallback => {
                let agent = Agent::new(Arc::clone(&agent));

                object_server.at(path, agent).await.unwrap().is_some()
            }
            Kind::Deaf => {
                let agent = Deaf(Arc::clone(&agent));

                object_server.at(path, agent).await.unwrap().is_some()
            }
        };
        assert!(!taken, "an agent is served at {path} already");
        let fallback = matches!(kind, Kind::Fallback);
        let options = HashMap::from([("fallback", Variant::from(fallback))]);
        setup
            .proxy_on(connection)
            .await
            .register_authentication_agent_with_options(subject, LOCALE, path, &options)
            .await
            .unwrap();

        agent
    }

    /// Records `request`, and tells its index among the requests.
    fn record(&self, request: Request<'static>) -> usize {
        let (index, wakers) = {
            let mut state = self.lock();
            state.requests.push(request);

            (state.requests.len() - 1, mem::take(&mut state.wakers))
        };
        wakers.into_iter().for_each(Waker::wake);

        index
    }

    /// Records the `outcome` of a response.
    fn record_response(&self, outcome: Result<(), Error>) {
        let wakers = {
            let mut state = self.lock();
            state.responses.push(outcome);

            mem::take(&mut state.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    /// Waits until `done` holds for its state.
    async fn until<F>(&self, done: F)
    where
        F: Fn(&State) -> bool,
    {
        poll_fn(|cx| {
            let mut state = self.lock();
            if done(&state) {
                return Poll::Ready(());
            }
            state.wakers.push(cx.waker().clone());

            Poll::Pending
        })
        .await;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

impl Handler for TestAgent {
    async fn begin_authentication(&self, request: Request<'_>) -> Result<(), Error> {
        let request = request.into_owned();
        let cookie = request.cookie.clone();
        let index = self.record(request);
        let reply = &self.replies[index.min(self.replies.len() - 1)];
        for response in &reply.responses {
            let outcome = response.make(&self.helper, &cookie).await;
            self.record_response(outcome);
        }

        match reply.answer {
            Answer::Done => Ok(()),
            Answer::Dismissed => Err(Error::Cancelled("The user dismissed the dialog".into())),
            Answer::Failed => Err(Error::Failed("The user did not authenticate".into())),
            Answer::DoneOnRelease => {
                self.until(|state| state.released).await;

                Ok(())
            }
            Answer::Never => pending().await,
        }
    }
}

/// What a [`TestAgent`] has seen, and the wakers of those who wait for it to see more.
#[derive(Default)]
struct State {
    requests: Vec<Request<'static>>,
    /// The outcomes of the responses that it has made, and not handed out yet.
    responses: Vec<Result<(), Error>>,
    /// Whether the test has released the requests that wait for it.
    released: bool,
    /// The wakers of the tasks that wait for a request, a response or the release.
    wakers: Vec<Waker>,
}

/// How a [`TestAgent`] is served and registered.
#[derive(Clone, Copy)]
enum Kind {
    /// By zbus_polkit's `Agent`.
    Plain,
    /// Same as [`Kind::Plain`], as a fallback agent.
    Fallback,
    /// As an agent that ignores `CancelAuthentication`: see [`Deaf`].
    Deaf,
}

/// A [`TestAgent`] served as an agent that ignores `CancelAuthentication`, as an agent may.
struct Deaf(Arc<TestAgent>);

#[zbus::interface(name = "org.freedesktop.PolicyKit1.AuthenticationAgent")]
impl Deaf {
    async fn begin_authentication(
        &self,
        action_id: &str,
        message: &str,
        icon_name: &str,
        details: HashMap<Str<'_>, Str<'_>>,
        cookie: &str,
        identities: Vec<Identity<'_>>,
    ) -> Result<(), Error> {
        let request = Request {
            action_id: action_id.into(),
            message: message.into(),
            icon_name: icon_name.into(),
            details,
            cookie: cookie.into(),
            identities,
        };

        self.0.begin_authentication(request).await
    }

    /// Ignores the cancellation of the authentication with `cookie`.
    fn cancel_authentication(&self, cookie: &str) {
        let _ = cookie;
    }
}

/// What a [`TestAgent`] does with a request: the responses that it makes, in turn, as polkit's
/// helper would, and then how it answers.
struct Reply {
    responses: Vec<Response>,
    answer: Answer,
}

/// How a [`TestAgent`] answers a request, once it has made its responses.
#[derive(Clone, Copy)]
enum Answer {
    /// Success, whatever came of the responses.
    Done,
    /// `Cancelled`, as an agent whose user dismissed it.
    Dismissed,
    /// `Failed`, as for any other failure.
    Failed,
    /// Success, once the test releases the request.
    DoneOnRelease,
    /// None: it waits until the authority cancels the authentication, or its connection closes.
    Never,
}

/// A response of polkit's helper, as a [`TestAgent`] makes it.
#[derive(Clone)]
struct Response {
    method: Method,
    /// The cookie, made from the request's.
    cookie: fn(&str) -> String,
    /// The uid of the agent's user, which `…2` passes, and `…3` with the agent's process.
    uid: u32,
    identity: Identity<'static>,
}

impl Response {
    /// Makes the response through `authority`, for the request with `cookie`.
    async fn make(&self, authority: &AuthorityProxy<'_>, cookie: &str) -> Result<(), Error> {
        let cookie = (self.cookie)(cookie);
        let made = match self.method {
            Method::Response => {
                authority
                    .authentication_agent_response(&cookie, &self.identity)
                    .await
            }
            Method::Response2 => {
                authority
                    .authentication_agent_response2(self.uid, &cookie, &self.identity)
                    .await
            }
            Method::Response3(process) => {
                let agent = process
                    .subject(authority.inner().connection(), self.uid)
                    .await;

                authority
                    .authentication_agent_response3(&cookie, &self.identity, &agent)
                    .await
            }
        };

        made.map_err(Error::from)
    }
}

/// The methods that polkit's helper responds by.
#[derive(Clone, Copy, Debug)]
enum Method {
    /// `AuthenticationAgentResponse`, which passes no uid.
    Response,
    /// `AuthenticationAgentResponse2`, which polkit's setuid helper calls.
    Response2,
    /// `AuthenticationAgentResponse3`, which polkit's socket-activated helper calls, with the
    /// agent's process.
    Response3(AgentProcess),
}

/// The agent's process, as a [`TestAgent`] passes it with `…3`. A process of the test's user
/// stands in for it.
#[derive(Clone, Copy, Debug)]
enum AgentProcess {
    /// The bus's process, by a pidfd.
    Pidfd,
    /// The test's process, by its pid, and its start time.
    Pid,
    /// By a pid that no process has.
    Gone,
    /// By the test's pid, with another start time than its process's.
    Replaced,
    /// A session, which isn't a process.
    Session,
}

impl AgentProcess {
    /// The subject that stands for it, passed with `uid`. A pidfd is of the bus's end of
    /// `connection`.
    async fn subject(self, connection: &Connection, uid: u32) -> Subject<'static> {
        let pid = process::id();
        let uid = uid.cast_signed();
        match self {
            Self::Pidfd => {
                let (pidfd, _) = bus_pidfd(connection).await;

                Subject::new_for_owner(pidfd, uid)
            }
            Self::Pid => Subject::new_for_pid(pid, None, Some(uid)).unwrap(),
            Self::Gone => Subject::new_for_pid(u32::MAX, Some(1), Some(uid)).unwrap(),
            Self::Replaced => {
                let start_time = proc::start_time(pid).unwrap() + 1;

                Subject::new_for_pid(pid, Some(start_time), Some(uid)).unwrap()
            }
            Self::Session => own_session(),
        }
    }
}

/// A process of the test's own, killed and reaped once it's ended, or dropped.
struct Child(process::Child);

impl Child {
    /// A process that sleeps for a minute.
    fn sleep() -> Self {
        Self(Command::new("sleep").arg("60").spawn().unwrap())
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Kills and reaps the process.
    fn end(mut self) {
        self.kill();
    }

    fn kill(&mut self) {
        // Errors only for a process that has been reaped already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A reply that makes a response by `method` (see [`response`]), and then succeeds.
fn respond(method: Method) -> Reply {
    Reply {
        responses: vec![response(method)],
        answer: Answer::Done,
    }
}

/// A response by `method`, with the request's cookie, for an agent of the test's user, that root
/// authenticated.
fn response(method: Method) -> Response {
    Response {
        method,
        cookie: str::to_owned,
        uid: own_uid(),
        identity: Identity::new_for_unix_user(0),
    }
}

/// Runs `check` until `until` is done, which must be before the check ends.
async fn while_checking<F, U>(mut check: Pin<&mut F>, until: U)
where
    F: Future,
    F::Output: Debug,
    U: Future<Output = ()>,
{
    let mut until = pin!(until);
    poll_fn(|cx| {
        if let Poll::Ready(result) = check.as_mut().poll(cx) {
            panic!("the check ended first: {result:?}");
        }

        until.as_mut().poll(cx)
    })
    .await;
}

/// The next item of `stream`, if it's there already.
fn next_now<S>(stream: Pin<&mut S>) -> Option<S::Item>
where
    S: Stream,
{
    match stream.poll_next(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(item) => item,
        Poll::Pending => None,
    }
}

/// Checks whether the test's process is authorized for [`ACTION_ID`], without details and with
/// [`FLAGS`], from the setup's client.
async fn check(setup: &Setup) -> Result<AuthorizationResult<'static>, Error> {
    check_with(setup, ACTION_ID, &own_process(), &[], FLAGS).await
}

/// Checks whether `subject` is authorized for the action with `action_id`, with `details` and
/// `flags`, from the setup's client.
async fn check_with(
    setup: &Setup,
    action_id: &str,
    subject: &Subject<'_>,
    details: &[(&str, &str)],
    flags: CheckAuthorizationFlags,
) -> Result<AuthorizationResult<'static>, Error> {
    let details = HashMap::from_iter(details.iter().copied());

    setup
        .proxy()
        .await
        .check_authorization(subject, action_id, &details, flags, "")
        .await
        .map_err(Error::from)
}

/// A `unix-process` subject for the test's process, with its uid.
fn own_process() -> Subject<'static> {
    Subject::new_for_pid(process::id(), None, None).unwrap()
}

/// The session that holds the test's process.
fn own_session() -> Subject<'static> {
    Subject::new_for_unix_session("c1")
}

/// A subject of [`OTHER_UID`], who isn't an administrator, without a session: the bus's process,
/// which no session of the fake logind holds, passed with the uid of a user without a display
/// session.
async fn other_users_process(setup: &Setup) -> Subject<'static> {
    let (pidfd, _) = bus_pidfd(&setup.client).await;

    Subject::new_for_owner(pidfd, OTHER_UID.cast_signed())
}

/// The result for a subject that is authorized.
fn authorized() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: true,
        is_challenge: false,
        details: auth_admin(),
    }
}

/// The result for a subject that didn't authenticate.
fn unauthorized() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: false,
        is_challenge: false,
        details: auth_admin(),
    }
}

/// The result for a subject whose authentication the agent's user dismissed.
fn dismissed() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: false,
        is_challenge: false,
        details: HashMap::from([
            ("polkit.result".into(), "auth_admin".into()),
            ("polkit.dismissed".into(), "true".into()),
        ]),
    }
}

/// The result for a subject that could authenticate, without an agent to ask it.
fn challenge() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: false,
        is_challenge: true,
        details: auth_admin(),
    }
}

/// The details of a result for a subject that had to authenticate as an administrator, in a check
/// without details.
fn auth_admin() -> HashMap<Str<'static>, Str<'static>> {
    HashMap::from([("polkit.result".into(), "auth_admin".into())])
}

/// A `Failed` error with the given message.
fn failed(message: &str) -> Error {
    Error::Failed(message.into())
}

/// The flags of a round trip: with user interaction, and root, as the test is, checked too.
const FLAGS: CheckAuthorizationFlags =
    CheckAuthorizationFlags::ALLOW_USER_INTERACTION.union(CheckAuthorizationFlags::ALWAYS_CHECK);

/// The methods that polkit's helper responds by, oldest first.
const METHODS: [Method; 3] = [
    Method::Response,
    Method::Response2,
    Method::Response3(AgentProcess::Pidfd),
];

/// The action that the tests check for: pkexec's.
const ACTION_ID: &str = "org.freedesktop.policykit.exec";

/// Another action, to tell checks apart.
const OTHER_ACTION_ID: &str = "org.freedesktop.login1.reboot";

/// The path of the agent of a test.
const AGENT: &str = "/org/example/Agent";

/// The path of another agent of a test.
const OTHER: &str = "/org/example/OtherAgent";

/// The locale that the agents register with.
const LOCALE: &str = "en_US.UTF-8";

/// polkitd's error for a response whose cookie isn't that of an authentication in progress, or
/// whose uid isn't that of its agent's user.
const NO_SESSION: &str = "No session for cookie";

/// polkitd's error for a response whose identity isn't one of those that the agent offered.
const WRONG_IDENTITY: &str = "The authenticated identity is wrong";
