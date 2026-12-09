-- 071_observed_extension_stops.sql — how many times a device's macOS extension ended without being told to stop,
-- as the root guard on the device counted them, and when it last did.
--
-- The guard keeps a Mac that fails closed closed while its extension is gone, so the traffic shows nothing; the
-- count is how an administrator learns that something keeps making the extension end. Observation only.
ALTER TABLE observed_steer_exclusions
  ADD COLUMN IF NOT EXISTS extension_unexpected_stops integer NOT NULL DEFAULT 0;
ALTER TABLE observed_steer_exclusions
  ADD COLUMN IF NOT EXISTS extension_last_unexpected_stop_at text NOT NULL DEFAULT '';
