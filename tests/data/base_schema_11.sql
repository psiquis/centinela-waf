BEGIN TRANSACTION;
CREATE TABLE actors (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, asn INTEGER NOT NULL, ua TEXT NOT NULL, note TEXT NOT NULL,
  expires INTEGER, person TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL,
  object TEXT NOT NULL, detail TEXT NOT NULL, data TEXT NOT NULL DEFAULT '', prev TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '');
INSERT INTO "admin_audit" VALUES(1,1798752773,'ana','add','tenant:acme','name=ACME, use_llm=True, notifications=webhook,slack','','','8a0af9988cf87df41a951895f307c7c74cf1a75ade7a7642d7d00fa9d548a5e8');
CREATE TABLE agents (role TEXT PRIMARY KEY, connection TEXT NOT NULL, model TEXT NOT NULL);
CREATE TABLE api_tokens (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, user TEXT NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, last_used INTEGER, last_ip TEXT NOT NULL DEFAULT '',
  revoked INTEGER);
INSERT INTO "api_tokens" VALUES('t1','h','ana','soar','decide',1,2,NULL,'',NULL);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL,
  person TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  prev TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
INSERT INTO "audit" VALUES(1,'2d375280',1798752773,'ana','approved','seen','','','8f9661cf687f05bdca7c4e708ffa91c8e87f31a02742c415929749841c3daa34');
INSERT INTO "audit" VALUES(2,'2d375280',1798752773,'ana','applied','in the WAF','{"code": "history_in_waf", "params": {}}','8f9661cf687f05bdca7c4e708ffa91c8e87f31a02742c415929749841c3daa34','211f39714c6b2d0bd7dc7fc8cdfb904043163ed2ca8ab042b1bd54362b62e037');
CREATE TABLE connections (
  tenant TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, secret_env TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, id));
CREATE TABLE deliveries (
  proposal TEXT NOT NULL, channel TEXT NOT NULL, PRIMARY KEY (proposal, channel));
INSERT INTO "deliveries" VALUES('8655cfe4','tenant:webhook:OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_URL');
INSERT INTO "deliveries" VALUES('8655cfe4','tenant:slack:OAW_SECRET_ACME_NOTIFICATION_SLACK_URL');
INSERT INTO "deliveries" VALUES('56b08f4a','tenant:slack:OAW_SECRET_ACME_NOTIFICATION_SLACK_URL');
CREATE TABLE deployments (
  service TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL, person TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE model_connections (
  id TEXT PRIMARY KEY, data TEXT NOT NULL, secret_env TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL, user TEXT NOT NULL,
  text TEXT NOT NULL);
CREATE TABLE notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, tenant TEXT NOT NULL, message TEXT NOT NULL,
  sent INTEGER NOT NULL DEFAULT 0);
INSERT INTO "notices" VALUES(1,1798752773,'','{"code": "", "params": {}, "message": "an old notice"}',0);
CREATE TABLE notification_failures (
  tenant TEXT NOT NULL, channel TEXT NOT NULL, date INTEGER NOT NULL, error TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, channel));
INSERT INTO "notification_failures" VALUES('acme','tenant:webhook:OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_URL',1798752773,'{"code": "", "params": {}, "message": "Cannot connect"}',1);
CREATE TABLE proposals (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, window_start INTEGER NOT NULL, created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, times INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, signature TEXT NOT NULL,
  rule TEXT, data TEXT NOT NULL, status TEXT NOT NULL, expires INTEGER, notified INTEGER NOT NULL DEFAULT 0,
  applied TEXT, tenant TEXT NOT NULL DEFAULT 'local', assignee TEXT, priority INTEGER NOT NULL DEFAULT 2,
  reminded INTEGER, reminders INTEGER NOT NULL DEFAULT 0, campaign TEXT NOT NULL DEFAULT '', approval TEXT,
  brief TEXT, panel TEXT, panel_until INTEGER);
INSERT INTO "proposals" VALUES('8655cfe4','acme/shop',1798000000,1798752773,1798000000,1,'alert_with_rule','sig-a','{"asn": 64500, "ua": "curl"}','{"measurements": {"requests": 900, "clients": 3}, "coverage": 0.9, "collateral": 0.0, "collateral_upper": 0.01, "signals": {}, "shifts": []}','pending',NULL,1,NULL,'acme',NULL,2,1798000000,0,'',NULL,NULL,NULL,NULL);
INSERT INTO "proposals" VALUES('56b08f4a','acme/shop',1798000600,1798752773,1798000600,1,'alert_with_rule','sig-b','{"ja4": "t13d1516h2_8daaf6152771_02713d6af862"}','{"measurements": {"requests": 900, "clients": 3}, "coverage": 0.9, "collateral": 0.0, "collateral_upper": 0.01, "signals": {}, "shifts": []}','pending',NULL,0,NULL,'acme',NULL,2,1798000600,0,'',NULL,NULL,NULL,NULL);
INSERT INTO "proposals" VALUES('2d375280','acme/shop',1798001200,1798752773,1798001200,1,'alert_with_rule','sig-c','{"asn": 64501}','{"measurements": {"requests": 900, "clients": 3}, "coverage": 0.9, "collateral": 0.0, "collateral_upper": 0.01, "signals": {}, "shifts": []}','approved',2114112773,1,'{"manual": true, "since": 1798001300, "person": "ana"}','acme',NULL,2,1798001200,0,'',NULL,NULL,NULL,NULL);
CREATE TABLE recovery_codes (
  user TEXT NOT NULL, code_hash TEXT NOT NULL, PRIMARY KEY (user, code_hash));
CREATE TABLE services (
  tenant TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL,
  PRIMARY KEY (tenant, id));
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('inventory','1');
INSERT INTO "settings" VALUES('instance','c21dc482');
CREATE TABLE tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, contact TEXT NOT NULL, active INTEGER NOT NULL,
  use_llm INTEGER NOT NULL, notifications TEXT NOT NULL, created INTEGER NOT NULL, language TEXT NOT NULL DEFAULT 'en');
INSERT INTO "tenants" VALUES('acme','ACME','',1,1,'[{"type": "webhook", "url_env": "OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_URL", "signature_env": "OAW_SECRET_ACME_NOTIFICATION_WEBHOOK_SIGNATURE"}, {"type": "slack", "url_env": "OAW_SECRET_ACME_NOTIFICATION_SLACK_URL", "allow_http": true}]',1798752773,'en');
CREATE TABLE traffic (
  service TEXT NOT NULL, start INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, probing INTEGER NOT NULL, static_hits INTEGER NOT NULL,
  PRIMARY KEY (service, start, ja4, asn, ua, method, path)) WITHOUT ROWID;
CREATE TABLE traffic_hourly (
  service TEXT NOT NULL, hour INTEGER NOT NULL, ja4 TEXT NOT NULL, asn INTEGER NOT NULL,
  ua TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, n INTEGER NOT NULL,
  e4xx INTEGER NOT NULL, probing INTEGER NOT NULL, static_hits INTEGER NOT NULL,
  PRIMARY KEY (service, hour, ja4, asn, ua, method, path)) WITHOUT ROWID;
CREATE TABLE users (
  name TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL, tenants TEXT NOT NULL, active INTEGER NOT NULL,
  created INTEGER NOT NULL, failures INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  last_failure INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, totp_pending TEXT, totp_last INTEGER NOT NULL DEFAULT -1);
CREATE TABLE window_attempts (
  service TEXT NOT NULL, start INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (service, start));
CREATE TABLE windows (
  service TEXT NOT NULL, start INTEGER NOT NULL, total INTEGER NOT NULL, decision TEXT NOT NULL,
  grouping TEXT NOT NULL DEFAULT '', e5xx INTEGER NOT NULL DEFAULT 0, mitigated INTEGER NOT NULL DEFAULT 0,
  volume INTEGER NOT NULL DEFAULT 0, minutes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (service, start)) WITHOUT ROWID;
CREATE INDEX proposals_status ON proposals (service, status);
CREATE INDEX proposals_tenant ON proposals (tenant, status);
CREATE INDEX audit_proposal ON audit (proposal);
CREATE INDEX notes_proposal ON notes (proposal);
CREATE INDEX proposals_campaign ON proposals (campaign, window_start);
CREATE INDEX actors_service ON actors (service);
CREATE INDEX api_tokens_user ON api_tokens (user);
CREATE INDEX proposals_unnotified ON proposals (created) WHERE notified=0;
CREATE INDEX proposals_in_waf ON proposals (tenant, status) WHERE applied IS NOT NULL;
CREATE INDEX proposals_term ON proposals (expires) WHERE status='approved';
CREATE INDEX proposals_activity ON proposals (tenant, last_seen);
CREATE INDEX audit_activity ON audit (proposal, date)
;
CREATE TRIGGER inventory_tenants_insert AFTER INSERT ON tenants BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_tenants_update AFTER UPDATE ON tenants BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_tenants_delete AFTER DELETE ON tenants BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_connections_insert AFTER INSERT ON connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_connections_update AFTER UPDATE ON connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_connections_delete AFTER DELETE ON connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_services_insert AFTER INSERT ON services BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_services_update AFTER UPDATE ON services BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_services_delete AFTER DELETE ON services BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_model_connections_insert AFTER INSERT ON model_connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_model_connections_update AFTER UPDATE ON model_connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_model_connections_delete AFTER DELETE ON model_connections BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_agents_insert AFTER INSERT ON agents BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_agents_update AFTER UPDATE ON agents BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
CREATE TRIGGER inventory_agents_delete AFTER DELETE ON agents BEGIN UPDATE settings SET value = value + 1 WHERE key = 'inventory'; END;
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('admin_audit',1);
INSERT INTO "sqlite_sequence" VALUES('audit',2);
INSERT INTO "sqlite_sequence" VALUES('notices',1);
PRAGMA user_version=11;
COMMIT;
