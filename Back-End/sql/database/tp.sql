USE prepspace_rrb;

UPDATE questions
SET passage_html = REGEXP_REPLACE(passage_html, '^<p>Directions \\([0-9]+–[0-9]+\\):[^<]*</p>', '')
WHERE test_id IN ('mock-02','mock-03','mock-04')
  AND passage_html REGEXP '^<p>Directions \\([0-9]+–[0-9]+\\):[^<]*</p><';
  
  
USE prepspace_rrb;

ALTER TABLE tests
  ADD COLUMN exam_category VARCHAR(40) NOT NULL DEFAULT 'RRB' AFTER test_type;

-- Existing tests are all RRB:
UPDATE tests SET exam_category = 'RRB';

USE prepspace_rrb;

ALTER TABLE tests
  ADD COLUMN sub_category VARCHAR(60) NULL AFTER exam_category;