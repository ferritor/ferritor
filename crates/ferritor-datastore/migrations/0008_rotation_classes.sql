-- The rotation reminders by class: ferritor.rotation is `true` or a
-- rotation class's name (`pci`, `sox`), each with its own maximum age, and
-- a class taken out of the config must still be counted. So the count and
-- `list --overdue`/`--flagged` find every path with the key, whatever its
-- value: `labels ? 'ferritor.rotation'`, which paths_labels (jsonb_path_ops,
-- containment only) can't answer. A partial index of the flagged paths
-- alone, by their class: as small as the flagged set, and nothing for a
-- write to maintain on a path without the flag.
--
-- Not CONCURRENTLY: a build interrupted (the server stopped during its
-- startup) would leave an invalid index that a retry's IF NOT EXISTS keeps
-- and the planner never uses. The plain build holds writes to paths while
-- it scans the table: 0.3 s over 10M synthetic paths, a server starting
-- during a rolling upgrade.
CREATE INDEX paths_rotation ON paths ((labels ->> 'ferritor.rotation'))
    WHERE labels ? 'ferritor.rotation';
