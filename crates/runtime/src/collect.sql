DELETE FROM uploads
WHERE staged <= unixepoch() - 3600
  AND NOT EXISTS (SELECT 1 FROM job_inputs WHERE hash = uploads.hash)
  AND NOT EXISTS (
      SELECT 1 FROM jobs
      WHERE receipt IS NULL AND
            (project = uploads.hash OR json_extract(snapshot, '$.manifestSha256') = uploads.hash)
  )
