USE SenateVotes;

SELECT
    s.lastname,
    s.firstname,
    s.party,

    SUM(CASE 
        WHEN v1.vote = v2.vote AND v1.vote <> 'A' 
        THEN 1 
        ELSE 0 
    END) AS agreements,

    SUM(CASE 
        WHEN v1.vote <> v2.vote 
        AND v1.vote <> 'A' 
        AND v2.vote <> 'A'
        THEN 1 
        ELSE 0 
    END) AS disagreements,

    (
        SUM(CASE 
            WHEN v1.vote = v2.vote AND v1.vote <> 'A' 
            THEN 1 
            ELSE 0 
        END)
        -
        SUM(CASE 
            WHEN v1.vote <> v2.vote 
            AND v1.vote <> 'A' 
            AND v2.vote <> 'A'
            THEN 1 
            ELSE 0 
        END)
    ) 
    /
    NULLIF(
        SUM(CASE 
            WHEN v1.vote = v2.vote AND v1.vote <> 'A' 
            THEN 1 
            ELSE 0 
        END)
        +
        SUM(CASE 
            WHEN v1.vote <> v2.vote 
            AND v1.vote <> 'A' 
            AND v2.vote <> 'A'
            THEN 1 
            ELSE 0 
        END),
        0
    ) AS agreement_index

FROM senator s
JOIN voted v1
    ON s.id = v1.sen_id

JOIN voted v2
    ON v1.congress = v2.congress
   AND v1.session = v2.session
   AND v1.number = v2.number

WHERE v2.sen_id = 'S355'

GROUP BY
    s.id,
    s.lastname,
    s.firstname,
    s.party

ORDER BY
    agreement_index DESC;