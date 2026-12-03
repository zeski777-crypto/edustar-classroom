UPDATE es_users
SET label = '교사'
WHERE role = 'teacher' AND btrim(label) ~ '^[0-9]{6}$';
