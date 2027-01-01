//! A request that stands in a queue is not worked on. The proxy hears of it through the task, so
//! that a pool or an inspection need not know whose request it holds.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

/// Whose request the task works on.
pub trait Waiter: Send + Sync {
    /// It stands in a queue from now.
    fn join(&self);
    /// It left the queue. `false`: it was given up on there, and the work of the task is dropped.
    fn leave(&self) -> bool;
}

tokio::task_local! {
    /// Set only around work that is dropped once [`Waiter::leave`] says `false`.
    pub static WAITER: Arc<dyn Waiter>;
}

/// Runs `wait`, a place in a queue unless it is over at once. When the waiter was given up on this
/// never returns, so that nothing is done for it past the queue.
pub async fn queued<T>(wait: impl Future<Output = T>) -> T {
    let mut wait = pin!(wait);
    if let Poll::Ready(done) = poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx))).await {
        return done;
    }
    let Ok(waiter) = WAITER.try_with(Arc::clone) else {
        return wait.await;
    };
    waiter.join();
    let mut place = InQueue(Some(waiter));
    let done = wait.await;
    if !place.leave() {
        std::future::pending::<()>().await;
    }
    done
}

/// Leaves the queue also when the wait is dropped.
struct InQueue(Option<Arc<dyn Waiter>>);

impl InQueue {
    fn leave(&mut self) -> bool {
        self.0.take().is_none_or(|waiter| waiter.leave())
    }
}

impl Drop for InQueue {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering::SeqCst};
    use std::time::Duration;
    use tokio::sync::Semaphore;
    use tokio::time::timeout;

    #[derive(Default)]
    struct Queue {
        joined: AtomicIsize,
        left: AtomicIsize,
        given_up: AtomicBool,
    }

    impl Waiter for Queue {
        fn join(&self) {
            self.joined.fetch_add(1, SeqCst);
        }

        fn leave(&self) -> bool {
            self.left.fetch_add(1, SeqCst);
            !self.given_up.load(SeqCst)
        }
    }

    fn counts(queue: &Queue) -> (isize, isize) {
        (queue.joined.load(SeqCst), queue.left.load(SeqCst))
    }

    #[tokio::test]
    async fn only_a_wait_that_is_not_over_at_once_is_a_queue() {
        let queue = Arc::new(Queue::default());
        let slots = Arc::new(Semaphore::new(1));
        let wait =
            |slots: Arc<Semaphore>| WAITER.scope(queue.clone(), queued(slots.acquire_owned()));
        let held = wait(slots.clone()).await.unwrap();
        assert_eq!(counts(&queue), (0, 0));

        // Dropped in the queue: it leaves.
        let soon = Duration::from_millis(20);
        assert!(timeout(soon, wait(slots.clone())).await.is_err());
        assert_eq!(counts(&queue), (1, 1));

        let next = tokio::spawn(wait(slots.clone()));
        tokio::time::sleep(soon).await;
        assert_eq!(counts(&queue), (2, 1));
        drop(held);
        let held = next.await.unwrap().unwrap();
        assert_eq!(counts(&queue), (2, 2));

        // Given up on in the queue: the wait never returns, though its slot came.
        let mut next = tokio::spawn(wait(slots.clone()));
        tokio::time::sleep(soon).await;
        queue.given_up.store(true, SeqCst);
        drop(held);
        assert!(timeout(soon, &mut next).await.is_err());
        next.abort();
    }
}
