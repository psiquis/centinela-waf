BEGIN TRANSACTION;
CREATE TABLE actors (
  id TEXT PRIMARY KEY, service TEXT NOT NULL, asn INTEGER NOT NULL, ua TEXT NOT NULL, note TEXT NOT NULL,
  expires INTEGER, person TEXT NOT NULL, created INTEGER NOT NULL);
INSERT INTO "actors" VALUES('71cff3c2','acme/web',64500,'','partner',NULL,'ana',1798700000);
CREATE TABLE admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, date INTEGER NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL,
  object TEXT NOT NULL, detail TEXT NOT NULL, data TEXT NOT NULL DEFAULT '', prev TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '');
INSERT INTO "admin_audit" VALUES(1,1798700000,'oaw','add','tenant:acme','name=ACME, use_llm=True, notifications=','','','c546b439f89d0298cf9a84e2acd0cec7531cfa71a3f3452e7fe0dd957ca868a7');
INSERT INTO "admin_audit" VALUES(2,1798700000,'oaw','add','tenant:globex','name=Globex, use_llm=False, notifications=','','c546b439f89d0298cf9a84e2acd0cec7531cfa71a3f3452e7fe0dd957ca868a7','f208f0858dac4f156c3f042f4b41ba6df66aa664f4bb16c255b1df8e84242fe0');
INSERT INTO "admin_audit" VALUES(3,1798700000,'oaw','add','connection:acme/s','type=splunk, destination=https://s.example','','f208f0858dac4f156c3f042f4b41ba6df66aa664f4bb16c255b1df8e84242fe0','722bedd9ca59be5d36d9ad0a11d4ce4ed28d5dd695349a25a179181ab2e8c353');
INSERT INTO "admin_audit" VALUES(4,1798700000,'oaw','add','service:acme/web','waf=aws, connection=s','','722bedd9ca59be5d36d9ad0a11d4ce4ed28d5dd695349a25a179181ab2e8c353','d71b5ccbf5e7faffe30dde8de7cf63bdbff6a22b1afd6509393e032e7d16398b');
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL,
  person TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  prev TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
INSERT INTO "audit" VALUES(1,'d5c61916',1798700000,'ana','approved','seen','','','a037643565de26ae6ea7dcf70e18b1320d00b41e18fbd330cdec10ab9c8011f7');
INSERT INTO "audit" VALUES(2,'3f9c885e',1798700000,'ana','legitimate','release','','a037643565de26ae6ea7dcf70e18b1320d00b41e18fbd330cdec10ab9c8011f7','15213d9999e63cf170c0b97ddd1dac24dcd489e554d8bb2845f1105fbf16b2e4');
CREATE TABLE connections (
  tenant TEXT NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL, secret_env TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (tenant, id));
INSERT INTO "connections" VALUES('acme','s','splunk','{"url": "https://s.example"}','OAW_SECRET_ACME_S',1);
CREATE TABLE deliveries (
  proposal TEXT NOT NULL, channel TEXT NOT NULL, PRIMARY KEY (proposal, channel));
CREATE TABLE deployments (
  service TEXT NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL, person TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, proposal TEXT NOT NULL, date INTEGER NOT NULL, user TEXT NOT NULL,
  text TEXT NOT NULL);
INSERT INTO "notes" VALUES(1,'d5c61916',1798700000,'ana','note');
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
  reminded INTEGER, reminders INTEGER NOT NULL DEFAULT 0, campaign TEXT NOT NULL DEFAULT '', approval TEXT);
INSERT INTO "proposals" VALUES('d5c61916','acme/web',1798600200,1798700000,1798600200,1,'alert_with_rule','focus:1','{"asn": 64505}','{"shifts": [{"field": "asn", "value": 64505, "before": 0.001, "now": 0.41, "effect": 1.2}], "signals": {"errors": true, "many_paths": true, "probing": false, "sensitive_path": false, "no_static_assets": false}, "measurements": {"requests": 1240, "clients": 3, "top_client_pct": 40.0, "distinct_paths": 900, "pct_4xx": 88.0, "pct_probing": 2.0, "pct_static": 0.0, "pct_5xx": 0.4, "share_pct": 41.0}, "coverage": 0.97, "matches": 1240, "collateral": 0.0, "collateral_upper": 0.0002, "reason": "", "reason_code": "", "reason_params": {}, "verdict": "attack", "explanation": "One network went from 0.1% to 41% of the traffic and 88% of its requests fail.", "debate": []}','approved',1798786400,0,NULL,'acme',NULL,1,1798600200,0,'',NULL);
INSERT INTO "proposals" VALUES('3f9c885e','acme/web',1798603200,1798700000,1798603200,1,'alert_without_rule','focus:2',NULL,'{"shifts": [{"field": "asn", "value": 64505, "before": 0.001, "now": 0.41, "effect": 1.2}], "signals": {"errors": true, "many_paths": true, "probing": false, "sensitive_path": false, "no_static_assets": false}, "measurements": {"requests": 1240, "clients": 3, "top_client_pct": 40.0, "distinct_paths": 900, "pct_4xx": 88.0, "pct_probing": 2.0, "pct_static": 0.0, "pct_5xx": 0.4, "share_pct": 41.0}, "coverage": 0.97, "matches": 1240, "collateral": 0.0, "collateral_upper": 0.0002, "reason": "the model believes the traffic is legitimate", "reason_code": "llm_says_legitimate", "reason_params": {}, "verdict": "benign", "explanation": "It looks like a new version of the app.", "debate": [["debate_attack", "x"], ["debate_legitimate", "y"]], "vetoed_rule": {"asn": 64505}}','legitimate',NULL,0,NULL,'acme',NULL,3,1798603200,0,'',NULL);
INSERT INTO "proposals" VALUES('eb746994','globex/web',1798606200,1798700000,1798606200,1,'volume_alert','volume:',NULL,'{"shifts": [], "signals": {}, "measurements": {"requests": 1240, "clients": 3, "top_client_pct": 40.0, "distinct_paths": 900, "pct_4xx": 88.0, "pct_probing": 2.0, "pct_static": 0.0, "pct_5xx": 0.4, "share_pct": 41.0}, "coverage": 0.97, "matches": 1240, "collateral": 0.0, "collateral_upper": 0.0002, "reason": "", "reason_code": "", "reason_params": {}, "volume": {"path": "", "type": "requests", "now": 9000, "median": 1500, "factor": 6.0}}','pending',NULL,0,NULL,'globex',NULL,2,1798606200,0,'',NULL);
CREATE TABLE services (
  tenant TEXT NOT NULL, id TEXT NOT NULL, config TEXT NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL,
  PRIMARY KEY (tenant, id));
INSERT INTO "services" VALUES('acme','web','{"connection": "s", "waf": "aws", "source": {"query": "search x"}}',1,1798700000);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO "settings" VALUES('inventory','4');
INSERT INTO "settings" VALUES('instance','438a1a85');
CREATE TABLE tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, contact TEXT NOT NULL, active INTEGER NOT NULL,
  use_llm INTEGER NOT NULL, notifications TEXT NOT NULL, created INTEGER NOT NULL, language TEXT NOT NULL DEFAULT 'en');
INSERT INTO "tenants" VALUES('acme','ACME','',1,1,'[]',1798700000,'es');
INSERT INTO "tenants" VALUES('globex','Globex','',1,0,'[]',1798700000,'en');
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
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('admin_audit',4);
INSERT INTO "sqlite_sequence" VALUES('audit',2);
INSERT INTO "sqlite_sequence" VALUES('notes',1);
PRAGMA user_version=8;
COMMIT;
