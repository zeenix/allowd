//! Tests of the method that allowd only stubs for now: the cancellation of checks.

use super::{Root, Setup};
use zbus_polkit::policykit1::Error;

#[tokio::test]
async fn no_check_can_be_cancelled() {
    let setup = Setup::new(Root::Me).await;

    let result = setup
        .proxy()
        .await
        .cancel_check_authorization("cancel-me")
        .await
        .map_err(Error::from);

    let name = setup.client.unique_name().unwrap();
    let message = format!("No such cancellation_id `cancel-me' for name {name}");
    assert_eq!(result, Err(Error::Failed(message.into())));
}
