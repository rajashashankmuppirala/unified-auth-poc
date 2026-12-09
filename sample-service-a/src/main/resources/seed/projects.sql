-- Fixtures (data-model.md §Seed data). Owners are the seeded user ids. Loaded once; a marker row keeps later edits.
INSERT INTO project (id, owner_id, name, description, visibility, status, version, created_at, updated_at) VALUES
 ('prj-alice-1', 'usr_00000000-0000-0000-0000-000000000001', 'Alice private project', 'Visible only to Alice', 'PRIVATE', 'ACTIVE', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
 ('prj-alice-2', 'usr_00000000-0000-0000-0000-000000000001', 'Alice published project', 'Visible to every signed-in caller', 'PUBLISHED', 'ACTIVE', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
 ('prj-bob-1',   'usr_00000000-0000-0000-0000-000000000002', 'Bob private project', 'Visible only to Bob', 'PRIVATE', 'ACTIVE', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
 ('prj-carol-1', 'usr_00000000-0000-0000-0000-000000000004', 'Carol published project', 'Published by the administrator', 'PUBLISHED', 'ACTIVE', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
