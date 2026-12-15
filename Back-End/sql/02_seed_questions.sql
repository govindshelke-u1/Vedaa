USE prepspace_rrb;

INSERT INTO tests (id, title, test_type, duration_mins, positive_mark, negative_mark, randomize_questions, question_limit)
VALUES
    ('mock-01', 'RRB Clerk Prelims Full Mock #01', 'Full Mock', 45, 1.00, 0.25, FALSE, NULL),
    ('sec-reasoning', 'Reasoning Prelims Sectional Set #02', 'Sectional', 20, 1.00, 0.25, FALSE, NULL),
    ('sec-quant', 'Numerical Ability Sectional Set #03', 'Sectional', 20, 1.00, 0.25, FALSE, NULL),
    ('speed-drill', 'Morning Speed Maths & Inequality Drill', 'Speed Drill', 10, 1.00, 0.25, FALSE, NULL)
ON DUPLICATE KEY UPDATE title = VALUES(title);

INSERT INTO questions (
    id, test_id, section, topic, question_order, passage_html, prompt,
    option_a, option_b, option_c, option_d, option_e,
    correct_index, explanation
)
VALUES
    ('q-m01-01', 'mock-01', 'Reasoning Ability', 'Syllogism', 1, NULL,
     'If ALL PENS are BOOKS and SOME BOOKS are TABLES, which conclusion is definitely true?',
     'Some tables are pens', 'All books are pens', 'Some books are pens', 'No pen is a table', 'All tables are books',
     2, 'All pens are books implies some books are pens.'),
    ('q-m01-02', 'mock-01', 'Reasoning Ability', 'Inequality', 2, NULL,
     'Statements: X > Y >= Z = W. Which is definitely false?',
     'X > W', 'Y >= W', 'Z = W', 'W > X', 'X > Z',
     3, 'Since X > W, W > X is definitely false.'),
    ('q-m01-03', 'mock-01', 'Reasoning Ability', 'Linear Seating', 3, NULL,
     'In a row of 29 boys facing north, Rohan is 10th from the left. What is his rank from the right?',
     '18th', '19th', '20th', '21st', '17th',
     2, '29 - 10 + 1 = 20th from the right.'),
    ('q-m01-04', 'mock-01', 'Numerical Ability', 'Simplification', 4, NULL,
     'What is 15% of 240 + 25% of 160?',
     '64', '70', '76', '80', '68',
     2, '36 + 40 = 76.'),
    ('q-m01-05', 'mock-01', 'Numerical Ability', 'Number Series', 5, NULL,
     'Find the missing number: 3, 6, 12, 24, ?',
     '36', '42', '48', '54', '60',
     2, 'Each term doubles: 24 * 2 = 48.'),
    ('q-m01-06', 'mock-01', 'Numerical Ability', 'Simplification', 6, NULL,
     'Solve for x: 3x + 15 = 60',
     '12', '15', '18', '20', '10',
     1, '3x = 45, so x = 15.')
ON DUPLICATE KEY UPDATE prompt = VALUES(prompt);