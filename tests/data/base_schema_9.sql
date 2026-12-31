BEGIN TRANSACTION;
CREATE TABLE actors (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, asn INTEGER NOT NULL, ua TEXT NOT NULL, note TEXT NOT NULL,
  expires INTEGER, person TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL,
  object TEXT NOT NULL, detail TEXT NOT NULL, data TEXT NOT NULL DEFAULT '', prev TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '');
INSERT INTO "admin_audit" VALUES(1,1798740257,'oaw','add','tenant:acme','name=ACME, use_llm=True, notifications=','','','5417919688f93ca0480b6fcbb37badabd8928d6706e3aaf3870d5651f7b76706');
INSERT INTO "admin_audit" VALUES(2,1798740257,'oaw','add','user:ana','role=analyst, tenants=acme','','5417919688f93ca0480b6fcbb37badabd8928d6706e3aaf3870d5651f7b76706','33385c84733aaffba7ac3b956d09904a4b458ddcb3458f5a97c06c5ee72349aa');
INSERT INTO "admin_audit" VALUES(3,1798740258,'oaw','add','user:admin','role=admin, tenants=','','33385c84733aaffba7ac3b956d09904a4b458ddcb3458f5a97c06c5ee72349aa','f1bcfef2437de4f45b745cd226e18a597ba4d7e5d45c14fd94fac967fe10b0f3');
CREATE TABLE agents (role TEXT PRIMARY KEY, connection TEXT NOT NULL, model TEXT NOT NULL);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL,
  person TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  prev TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
CREATE TABLE connections (
  tenant TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, secret_env TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, id));
CREATE TABLE deliveries (
  proposal TEXT NOT NULL, channel TEXT NOT NULL, PRIMARY KEY (proposal, channel));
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
CREATE TABLE notification_failures (
  tenant TEXT NOT NULL, channel TEXT NOT NULL, date INTEGER NOT NULL, error TEXT NOT NULL,
  times INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, channel));
CREATE TABLE proposals (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, window_start INTEGER NOT NULL, created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, times INTEGER NOT NULL DEFAULT 1, decision TEXT NOT NULL, signature TEXT NOT NULL,
  rule TEXT, data TEXT NOT NULL, status TEXT NOT NULL, expires INTEGER, notified INTEGER NOT NULL DEFAULT 0,
  applied TEXT, tenant TEXT NOT NULL DEFAULT 'local', assignee TEXT, priority INTEGER NOT NULL DEFAULT 2,
  reminded INTEGER, reminders INTEGER NOT NULL DEFAULT 0, campaign TEXT NOT NULL DEFAULT '', approval TEXT,
  brief TEXT, panel TEXT, panel_until INTEGER);
CREATE TABLE services (
  tenant TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL,
  PRIMARY KEY (tenant, id));
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('inventory','1');
INSERT INTO "settings" VALUES('instance','8d8ae607');
CREATE TABLE tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, contact TEXT NOT NULL, active INTEGER NOT NULL,
  use_llm INTEGER NOT NULL, notifications TEXT NOT NULL, created INTEGER NOT NULL, language TEXT NOT NULL DEFAULT 'en');
INSERT INTO "tenants" VALUES('acme','ACME','',1,1,'[]',1798740257,'en');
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
  last_failure INTEGER NOT NULL DEFAULT 0);
INSERT INTO "users" VALUES('ana','scrypt$131072$8$1$cf4618713d892d585c90f629b7090ba7$2992b406489a6b8d48ed05234cbb05ea51a60e11836dfdea2a725c23a154b88ca5874692d3bffe6725dd5a3d1d7051c1438dc700d45f77b9ca2ea94fca025ee5','analyst','["acme"]',1,1798740257,0,0,0);
INSERT INTO "users" VALUES('admin','scrypt$131072$8$1$2bc186d70df9852153dc441318fc75d6$3e8c1eb1d8f95630a89c9e2300aafad83e4ab590179d71f56e9b1c2c8d575c62f9e5cf8b690ed68f8fee25988a3a924623871c500ca9bfc48fb74ebabc6c0420','admin','[]',1,1798740258,0,0,0);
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
CREATE INDEX actors_service ON actors (service)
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
INSERT INTO "sqlite_sequence" VALUES('admin_audit',3);
COMMIT;
PRAGMA user_version=9;
