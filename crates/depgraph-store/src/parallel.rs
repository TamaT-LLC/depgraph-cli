//! Splitting batches over the available cores without changing the result.

use std::{sync::mpsc, thread};

use anyhow::Result;
use depgraph_protocol::parallel::{WAITING_CHUNKS, joined, thread_count};

/// Produces batches on this thread, maps them on others, and consumes the
/// results in production order on one more thread. `items` is an estimate of
/// the number of items in all batches.
pub(crate) fn produce_then_map<B: Send, R: Send, O: Send>(
    items: usize,
    produce: impl FnOnce(&mut dyn FnMut(B) -> Result<()>) -> Result<()>,
    map: impl Fn(B) -> Result<R> + Sync,
    mut output: O,
    mut consume: impl FnMut(&mut O, R) -> Result<()> + Send,
) -> Result<O> {
    let threads = thread_count(items);
    if threads == 1 {
        produce(&mut |batch| consume(&mut output, map(batch)?))?;
        return Ok(output);
    }
    let map = &map;
    thread::scope(|scope| {
        let (batches, results): (Vec<_>, Vec<_>) = (0..threads)
            .map(|_| {
                let (batch_sender, batches) = mpsc::sync_channel::<B>(WAITING_CHUNKS);
                let (sender, results) = mpsc::sync_channel::<Result<R>>(WAITING_CHUNKS);
                scope.spawn(move || {
                    for batch in batches {
                        if sender.send(map(batch)).is_err() {
                            return;
                        }
                    }
                });
                (batch_sender, results)
            })
            .unzip();
        let consumer = scope.spawn(move || {
            for receiver in results.iter().cycle() {
                match receiver.recv() {
                    Ok(result) => consume(&mut output, result?)?,
                    Err(mpsc::RecvError) => break,
                }
            }
            Ok::<_, anyhow::Error>(output)
        });
        let mut turn = 0;
        let produced = produce(&mut |batch| {
            batches[turn % threads]
                .send(batch)
                .map_err(|_| anyhow::anyhow!("an earlier batch failed"))?;
            turn += 1;
            Ok(())
        });
        drop(batches);
        // A failed batch comes before whatever stopped its production.
        let output = joined(consumer)?;
        produced?;
        Ok(output)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{bail, ensure};
    use depgraph_protocol::parallel::{CHUNK_ITEMS, MIN_ITEMS_PER_THREAD};

    const ITEMS: usize = MIN_ITEMS_PER_THREAD * 3 + 17;

    #[test]
    fn results_keep_the_production_order() -> Result<()> {
        let items = (0..ITEMS).collect::<Vec<_>>();
        let double = |chunk: &[usize]| chunk.iter().map(|item| item * 2).collect::<Vec<_>>();
        let produced = produce_then_map(
            ITEMS,
            |emit| items.chunks(100).try_for_each(|chunk| emit(chunk.to_vec())),
            |batch| Ok(double(&batch)),
            Vec::new(),
            |output, part| {
                output.extend(part);
                Ok(())
            },
        )?;
        assert_eq!(produced, double(&items));
        Ok(())
    }

    #[test]
    fn the_first_error_in_input_order_is_returned() {
        let items = (0..ITEMS).collect::<Vec<_>>();
        let fail_late = |chunk: &[usize]| {
            // The later failure is found first.
            if chunk.contains(&600) {
                thread::sleep(std::time::Duration::from_millis(20));
            }
            for item in chunk {
                ensure!(![600, 1_200].contains(item), "item {item}");
            }
            Ok(())
        };
        let produce = |emit: &mut dyn FnMut(Vec<usize>) -> Result<()>| {
            items
                .chunks(CHUNK_ITEMS)
                .try_for_each(|chunk| emit(chunk.to_vec()))?;
            bail!("production")
        };
        let failed = produce_then_map(
            ITEMS,
            produce,
            |batch| fail_late(&batch),
            (),
            |(), ()| Ok(()),
        );
        assert_eq!(failed.unwrap_err().to_string(), "item 600");
        let failed = produce_then_map(ITEMS, produce, |_| Ok(()), (), |(), ()| Ok(()));
        assert_eq!(failed.unwrap_err().to_string(), "production");
    }
}
