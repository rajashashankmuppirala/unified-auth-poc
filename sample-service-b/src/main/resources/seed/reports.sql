-- Fixtures (data-model.md §Seed data). project_id is stored by value and never trusted as authority.
INSERT INTO report (id, owner_id, project_id, title, content, visibility, created_by_actor, created_at) VALUES
 ('rpt-alice-1', 'usr_00000000-0000-0000-0000-000000000001', 'prj-alice-1', 'Alice private report', 'Private findings.', 'PRIVATE', NULL, CURRENT_TIMESTAMP),
 ('rpt-alice-2', 'usr_00000000-0000-0000-0000-000000000001', 'prj-alice-2', 'Alice published report', 'Published findings.', 'PUBLISHED', NULL, CURRENT_TIMESTAMP),
 ('rpt-bob-1',   'usr_00000000-0000-0000-0000-000000000002', 'prj-bob-1', 'Bob private report', 'Bob''s private findings.', 'PRIVATE', NULL, CURRENT_TIMESTAMP),
 ('rpt-carol-1', 'usr_00000000-0000-0000-0000-000000000004', 'prj-carol-1', 'Carol published report', 'Published by the administrator.', 'PUBLISHED', NULL, CURRENT_TIMESTAMP);
