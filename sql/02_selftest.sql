\set VERBOSITY terse
SELECT test, passed FROM elliva_tde_selftest();
SELECT count(*) FILTER (WHERE NOT passed) AS failures FROM elliva_tde_selftest();
