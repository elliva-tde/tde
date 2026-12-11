\set VERBOSITY terse
-- extension loads (preloaded via shared_preload_libraries)
SELECT elliva_tde_version();
SELECT extension_version, storage_hooks, server_api_version IS NULL AS no_server_api
  FROM elliva_tde_server_info();
