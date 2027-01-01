//! The room for answers that are in memory whole. All clients share it, so that many that ask for
//! a long answer and do not read it take no more than this. An answer that gets no room goes out
//! as it arrives from the application, and one that must be whole waits for its turn. Those have a
//! room of their own.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// An answer up to this length is held without asking.
pub(crate) const SMALL: usize = 64 << 10;
const STEP: usize = 64 << 10;
/// The most that all longer ones hold, which is also the longest that is ever held whole.
const ALL: usize = 64 << 20;
/// How long an answer waits for its turn to go past the room.
const TURN: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub(crate) struct AnswerRoom {
    /// One permit for each [`STEP`] bytes of [`ALL`].
    all: Arc<Semaphore>,
    /// The one answer that goes past the room, see [`Room::wait`].
    over: Arc<Semaphore>,
}

impl Default for AnswerRoom {
    fn default() -> AnswerRoom {
        AnswerRoom {
            all: Arc::new(Semaphore::new(ALL / STEP)),
            over: Arc::new(Semaphore::new(1)),
        }
    }
}

impl AnswerRoom {
    /// Whether answers are, or soon will be, sent without room.
    pub(crate) fn is_scarce(&self) -> bool {
        self.all.available_permits() < ALL / STEP / 8 || self.over.available_permits() == 0
    }
}

/// What one answer has of the room, given back when it is dropped.
#[derive(Debug, Default)]
pub struct Room(Option<Box<Held>>);

#[derive(Debug, Default)]
struct Held {
    has: Option<OwnedSemaphorePermit>,
    over: Option<OwnedSemaphorePermit>,
    /// The body was also held elsewhere when this was made.
    shared: bool,
}

impl Clone for Room {
    fn clone(&self) -> Room {
        Room::shared()
    }
}

impl Room {
    pub(crate) fn shared() -> Room {
        Room(Some(Box::new(Held {
            shared: true,
            ..Held::default()
        })))
    }

    pub(crate) fn is_shared(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.shared)
    }

    fn is_past(&self) -> bool {
        self.0.as_ref().is_some_and(|h| h.over.is_some())
    }

    /// Makes this enough for `len` bytes in all, when there is room now.
    pub(crate) fn grow(&mut self, room: &AnswerRoom, len: usize) -> bool {
        let more = self.missing(len);
        self.is_past()
            || more == 0
            || (room.all.clone())
                .try_acquire_many_owned(more)
                .map(|p| self.add(p))
                .is_ok()
    }

    /// [`Room::grow`] for an answer that must be whole. One at a time goes past the room and is done
    /// first, so that answers which each hold a part never wait for one another. False when its turn
    /// does not come in time.
    pub(crate) async fn wait(&mut self, room: &AnswerRoom, len: usize) -> bool {
        if !self.grow(room, len) {
            let turn = tokio::time::timeout(TURN, room.over.clone().acquire_owned()).await;
            let Ok(Ok(turn)) = turn else {
                return false;
            };
            self.0.get_or_insert_default().over = Some(turn);
        }
        true
    }

    fn missing(&self, len: usize) -> u32 {
        if len <= SMALL {
            return 0;
        }
        let has = self
            .0
            .as_ref()
            .and_then(|h| h.has.as_ref())
            .map_or(0, |p| p.num_permits());
        u32::try_from(len.div_ceil(STEP).saturating_sub(has)).unwrap_or(u32::MAX)
    }

    fn add(&mut self, permit: OwnedSemaphorePermit) {
        match &mut self.0.get_or_insert_default().has {
            Some(has) => has.merge(permit),
            has => *has = Some(permit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn long_answers_share_the_room_and_give_it_back() {
        let all = AnswerRoom::default();
        let mut first = Room::default();
        assert!(first.grow(&all, SMALL));
        assert_eq!(all.all.available_permits(), 1024);
        assert!(first.grow(&all, SMALL + 1) && first.grow(&all, 40 << 20));
        assert_eq!(all.all.available_permits(), 384);
        let mut second = first.clone();
        assert!(
            !second.grow(&all, 30 << 20),
            "a clone has no room of its own"
        );
        assert!(second.grow(&all, 24 << 20) && second.grow(&all, SMALL));
        let mut third = Room::default();
        assert!(third.grow(&all, SMALL) && !third.grow(&all, SMALL + 1));
        assert!(all.is_scarce());
        // Two that each hold a part and need more: one goes past the room, then the other.
        assert!(first.wait(&all, 50 << 20).await);
        let more = all.clone();
        let waits = tokio::spawn(async move { second.wait(&more, 30 << 20).await });
        tokio::task::yield_now().await;
        assert!(!waits.is_finished());
        drop(first);
        assert!(waits.await.unwrap());
        assert_eq!(all.all.available_permits(), 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_whose_turn_does_not_come_is_told() {
        let all = AnswerRoom::default();
        let (mut first, mut second) = (Room::default(), Room::default());
        assert!(first.wait(&all, ALL).await && second.wait(&all, SMALL + 1).await);
        assert!(!Room::default().wait(&all, SMALL + 1).await);
        drop(second);
        assert!(Room::default().wait(&all, SMALL + 1).await);
    }
}
