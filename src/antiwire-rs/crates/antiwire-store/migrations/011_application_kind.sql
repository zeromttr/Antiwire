-- What an application row stands for was written into its path: "Unknown (Exited)",
-- "Path unavailable" and so on, which every reader compared. The column says it, and the
-- path of a row that is no program is only the label shown for it.
ALTER TABLE applications ADD COLUMN kind TEXT NOT NULL DEFAULT 'program';

UPDATE applications SET kind = CASE
    WHEN app_path COLLATE NOCASE = 'System' THEN 'system'
    WHEN app_path COLLATE NOCASE IN ('Path unavailable', 'System / Elevated Process', '')
        THEN 'name_only'
    WHEN app_path COLLATE NOCASE IN ('Unknown (Exited)', 'Unknown (Access Denied)')
        THEN 'unidentified'
    WHEN app_path COLLATE NOCASE = 'Unknown (No Owner)' OR app_path LIKE 'Unknown (No Owner): %'
        THEN 'no_owner'
    ELSE 'program'
END;

-- Version 0.1.0 ended every name in ".exe", on Linux and macOS too, where a program's path
-- starts with "/" and its name is the last part of that path. A program that really is
-- called so there, as one run under Wine is, has the suffix in its path as well.
UPDATE applications
SET app_name = substr(app_name, 1, length(app_name) - 4)
WHERE substr(app_name, -4) = '.exe'
  AND (
      (
          kind = 'program'
          AND substr(app_path, 1, 1) = '/'
          AND substr(app_path, 3 - length(app_name))
              = '/' || substr(app_name, 1, length(app_name) - 4)
      )
      OR (
          kind IN ('unidentified', 'no_owner')
          AND app_name = 'unknown.exe'
          AND EXISTS (SELECT 1 FROM applications WHERE substr(app_path, 1, 1) = '/')
      )
  );
