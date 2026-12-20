-- The id of the device group an enrolment token names, which a rename does not change.
--
-- A token named its group by name alone, and the device joined that name when the token was spent. A group
-- renamed in between left the device in a group nobody had any more, so a rename was refused while unused
-- tokens named the group. With the id, the device joins the group that has it, under the name it has then, and
-- is refused when no group has it.
--
-- Empty for every token issued before this column existed: such a token still names its group by name alone,
-- and a rename of that group is still refused until it is used, revoked or expired.
ALTER TABLE enrolment_tokens ADD COLUMN IF NOT EXISTS device_group_id text NOT NULL DEFAULT '';
