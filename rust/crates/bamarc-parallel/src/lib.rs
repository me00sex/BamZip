//! Cancellable worker pool used by the format backends.

use bamarc_api::{Error, Result};

#[derive(Debug, Clone)]
pub struct WorkerPool {
    threads: usize,
}

impl WorkerPool {
    pub fn new(threads: usize) -> Self {
        Self { threads: threads.max(1) }
    }

    pub fn threads(&self) -> usize { self.threads }

    /// Run one closure per item. Cancellation is checked between items.
    pub fn for_each<T, F>(&self, items: Vec<T>, f: F) -> Result<()>
    where
        T: Send,
        F: Fn(T) -> Result<()> + Send + Sync,
    {
        if items.is_empty() {
            return Ok(());
        }
        let error = std::sync::Mutex::new(None::<Error>);
        let workers = self.threads.min(items.len()).max(1);
        let chunk_size = items.len().div_ceil(workers);
        return self.for_each_moved(items, &f, &error, workers, chunk_size);
    }

    fn for_each_moved<T, F>(
        &self,
        items: Vec<T>,
        f: &F,
        error: &std::sync::Mutex<Option<Error>>,
        workers: usize,
        chunk_size: usize,
    ) -> Result<()>
    where
        T: Send,
        F: Fn(T) -> Result<()> + Send + Sync,
    {
        let mut chunks: Vec<Vec<T>> = Vec::new();
        let mut iter = items.into_iter();
        loop {
            let chunk: Vec<T> = iter.by_ref().take(chunk_size).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(chunk);
        }
        std::thread::scope(|scope| {
            for chunk in chunks {
                scope.spawn(|| {
                    for item in chunk {
                        if error.lock().unwrap().is_some() {
                            return;
                        }
                        if let Err(e) = f(item) {
                            let mut slot = error.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
            let _ = workers;
        });
        match error.lock().unwrap().take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl Default for WorkerPool {
    fn default() -> Self {
        Self::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_all_items() {
        let pool = WorkerPool::new(2);
        let seen = std::sync::Mutex::new(0usize);
        pool.for_each((0..16).collect(), |_| {
            *seen.lock().unwrap() += 1;
            Ok(())
        }).unwrap();
        assert_eq!(*seen.lock().unwrap(), 16);
    }

    #[test]
    fn stops_on_first_error() {
        let pool = WorkerPool::new(1);
        let result = pool.for_each(vec![1, 2, 3], |item| {
            if item == 2 {
                Err(Error::Backend("boom".into()))
            } else {
                Ok(())
            }
        });
        assert!(matches!(result, Err(Error::Backend(_))));
    }
}
