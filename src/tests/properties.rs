//! Tests of the authority's static parts: its properties, and what it keeps.

use super::{Root, Setup};
use zbus_polkit::policykit1::{AuthorityFeatures, ImplicitAuthorization, Subject};

#[tokio::test]
async fn backend_is_allowd() {
    let setup = Setup::new(Root::Me).await;
    let proxy = setup.proxy().await;

    assert_eq!(&*proxy.backend_name().await.unwrap(), "allowd");
    assert_eq!(
        &*proxy.backend_version().await.unwrap(),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        proxy.backend_features().await.unwrap(),
        AuthorityFeatures::empty()
    );
}

#[tokio::test]
async fn polkits_exec_action_alone_is_known() {
    let setup = Setup::new(Root::Me).await;

    let actions = setup.proxy().await.enumerate_actions("").await.unwrap();

    let [exec] = &actions[..] else {
        panic!("not one action: {actions:?}");
    };
    assert_eq!(&*exec.action_id, "org.freedesktop.policykit.exec");
    let auth_admin = ImplicitAuthorization::AdministratorAuthenticationRequired;
    let implicit = [
        exec.implicit_any,
        exec.implicit_inactive,
        exec.implicit_active,
    ];
    assert_eq!(implicit, [auth_admin; 3]);
}

#[tokio::test]
async fn no_temporary_authorizations_are_kept() {
    let setup = Setup::new(Root::Me).await;
    let proxy = setup.proxy().await;
    let session = Subject::new_for_unix_session("1");

    assert!(
        proxy
            .enumerate_temporary_authorizations(&session)
            .await
            .unwrap()
            .is_empty()
    );
    proxy
        .revoke_temporary_authorizations(&session)
        .await
        .unwrap();
    proxy
        .revoke_temporary_authorization_by_id("no-such-id")
        .await
        .unwrap();
}
