USE SenateVotes;

SELECT s.lastname, s.firstname, COALESCE(a.absences, 0) AS absences FROM senator s
LEFT JOIN ( SELECT v.sen_id, COUNT(*) AS absences FROM voted v WHERE v.vote = 'A' GROUP BY v.sen_id) a
ON a.sen_id = s.id ORDER BY absences DESC, s.lastname, s.firstname;