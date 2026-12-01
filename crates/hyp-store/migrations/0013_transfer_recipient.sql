-- Keep the handle on the durable transfer record so relayed SSE offers retain it.
ALTER TABLE transfers ADD COLUMN to_handle TEXT;

-- Preserve routing for transfers already queued by older builds.
UPDATE transfers
SET to_handle = (SELECT value FROM metadata WHERE key = 'transfer_handle:' || transfers.id)
WHERE EXISTS (SELECT 1 FROM metadata WHERE key = 'transfer_handle:' || transfers.id);
