-- Every repository starts with the usual labels. Repositories that already exist and have no
-- labels at all get them too; one that already made its own set is left alone.
INSERT INTO labels (id, repo_id, name, color, description, created_at)
SELECT lower(hex(randomblob(16))), r.id, d.name, d.color, d.description, strftime('%Y-%m-%dT%H:%M:%SZ','now')
FROM repos r
JOIN (
    SELECT 'bug' AS name, '#d73a4a' AS color, 'Something is not working' AS description
    UNION ALL SELECT 'enhancement', '#1f9fb5', 'A new feature or an improvement'
    UNION ALL SELECT 'documentation', '#0075ca', 'Improvements or additions to the documentation'
    UNION ALL SELECT 'question', '#b04fc6', 'Further information is requested'
    UNION ALL SELECT 'good first issue', '#7057ff', 'Good for newcomers'
    UNION ALL SELECT 'help wanted', '#008672', 'Extra attention is needed'
    UNION ALL SELECT 'duplicate', '#8b949e', 'This already exists'
    UNION ALL SELECT 'wontfix', '#6e7681', 'This will not be worked on'
) d
WHERE NOT EXISTS (SELECT 1 FROM labels l WHERE l.repo_id = r.id);
