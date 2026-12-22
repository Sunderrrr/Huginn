//! Shared graceful-shutdown signal.
//!
//! Routes that can park a connection (SSE streams and long-polls) subscribe to
//! this signal so they end promptly when the process receives SIGTERM/SIGINT.

use std::sync::Arc;

use tokio::sync::watch;

/// Fire-once shutdown broadcaster. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Shutdown {
    tx: Arc<watch::Sender<bool>>,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    pub fn trigger(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn subscribe(&self) -> ShutdownSignal {
        ShutdownSignal {
            rx: self.tx.subscribe(),
        }
    }

    pub async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        wait_on(&mut rx).await;
    }
}

/// A receiver for one task's view of the shutdown signal.
#[derive(Debug, Clone)]
pub struct ShutdownSignal {
    rx: watch::Receiver<bool>,
}

impl ShutdownSignal {
    pub fn is_shutting_down(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves once shutdown is triggered. A signal whose broadcaster was
    /// dropped (isolated test states) never resolves.
    pub async fn wait(&self) {
        let mut rx = self.rx.clone();
        wait_on(&mut rx).await;
    }
}

async fn wait_on(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        match rx.changed().await {
            Ok(()) => {}
            Err(_) => std::future::pending::<()>().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn trigger_without_subscribers_is_not_lost() {
        let shutdown = Shutdown::new();
        shutdown.trigger();
        assert!(shutdown.is_shutting_down());
        let late = shutdown.subscribe();
        assert!(late.is_shutting_down());
    }

    #[tokio::test]
    async fn trigger_wakes_every_subscriber() {
        let shutdown = Shutdown::new();
        let one = shutdown.subscribe();
        let two = shutdown.subscribe();
        assert!(!one.is_shutting_down());
        let waiter = tokio::spawn(async move {
            one.wait().await;
            two.wait().await;
        });
        shutdown.trigger();
        assert!(shutdown.is_shutting_down());
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("signal delivered")
            .expect("waiter task");
    }
}
