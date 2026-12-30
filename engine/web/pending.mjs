// Queries pending changes waiting for the signed-in human via `change.list({ waitingForMe: true })`.

/**
 * Lists changes currently waiting for `humanActor` to approve, in creation order.
 */
export async function listWaitingForMe(humanActor, { maxItems = 200 } = {}) {
  const changes = [];
  let truncated = false;
  let cursor;
  do {
    const page = await humanActor.call('change.list', {
      waitingForMe: true,
      limit: Math.min(100, Math.max(1, maxItems - changes.length)),
      ...(cursor ? { cursor } : {}),
    });
    for (const change of page.changes) {
      changes.push(change);
    }
    cursor = page.cursor ?? undefined;
    if (cursor && changes.length >= maxItems) {
      truncated = true;
      break;
    }
  } while (cursor);
  return { changes, truncated };
}
