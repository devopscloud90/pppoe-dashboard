SELECT table_name, table_collation
FROM information_schema.tables
WHERE table_schema = 'radius'
ORDER BY table_name;
