-- ============================================================================
-- TechnoLabs v2.5 Pro & V8.0 AI — Cloudflare D1 SQL Database Schema (schema.sql)
-- Hayat Hospital Abha (Technolabs.online)
-- Prepared & Verified: Done by Jamal Asiri (Admin 👑 - 32726)
-- ============================================================================

CREATE TABLE IF NOT EXISTS app_state (
  state_key TEXT PRIMARY KEY,
  state_json TEXT NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  emp_id TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  phone TEXT,
  hiring_date TEXT,
  email TEXT,
  section TEXT,
  role TEXT DEFAULT 'staff',
  permissions_json TEXT
);

CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  barcode TEXT,
  company TEXT,
  category TEXT,
  lot TEXT,
  expiry TEXT,
  pack_size INTEGER DEFAULT 1,
  lab_boxes INTEGER DEFAULT 0,
  lab_carts INTEGER DEFAULT 0,
  wh_boxes INTEGER DEFAULT 0,
  wh_carts INTEGER DEFAULT 0,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  serial TEXT,
  dept TEXT,
  saturday_maint TEXT,
  cal_control TEXT,
  reagents TEXT,
  updated_by TEXT,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS lot_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  test_id TEXT NOT NULL,
  test_name TEXT NOT NULL,
  category TEXT,
  unit TEXT,
  ref_range TEXT,
  tea_limit TEXT,
  eval_mode TEXT,
  current_reagent TEXT,
  new_reagent TEXT,
  current_lot TEXT,
  new_lot TEXT,
  exp_current TEXT,
  exp_new TEXT,
  samples_json TEXT,
  avg_diff_unit TEXT,
  avg_diff_pct TEXT,
  final_status TEXT,
  technologist TEXT,
  supervisor TEXT,
  quality_officer TEXT,
  lab_director TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cap_tea_analytes (
  id TEXT PRIMARY KEY,
  cat TEXT NOT NULL,
  name TEXT NOT NULL,
  unit TEXT NOT NULL,
  ref_range TEXT,
  pct REAL,
  abs_limit REAL,
  text_limit TEXT,
  half_limit TEXT,
  test_type TEXT DEFAULT 'quant',
  is_custom INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_info TEXT NOT NULL,
  action TEXT NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS lab_kpis (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  phase TEXT NOT NULL,
  standard TEXT,
  dir TEXT DEFAULT 'max',
  target REAL NOT NULL,
  prev REAL,
  actual REAL NOT NULL,
  unit TEXT DEFAULT '%',
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS capa_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_date TEXT NOT NULL,
  event_type TEXT NOT NULL,
  description TEXT NOT NULL,
  root_cause TEXT,
  corrective_action TEXT,
  owner TEXT,
  status TEXT DEFAULT 'مغلق ومعتمد ✓',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- TechnoLabs v2 Relational Tables (Auth, OAuth Links, Persistent Sessions, Clinical v2)
-- ============================================================================

CREATE TABLE IF NOT EXISTS staff_credentials (
  emp_id TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  token_version INTEGER DEFAULT 1,
  must_change_password INTEGER DEFAULT 0,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS staff_oauth_links (
  provider TEXT NOT NULL,
  provider_sub TEXT NOT NULL,
  emp_id TEXT NOT NULL,
  email TEXT,
  display_name TEXT,
  linked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (provider, provider_sub)
);

CREATE TABLE IF NOT EXISTS device_sessions (
  session_id TEXT PRIMARY KEY,
  emp_id TEXT NOT NULL,
  role TEXT NOT NULL,
  provider TEXT DEFAULT 'password',
  token_hash TEXT UNIQUE NOT NULL,
  device_id TEXT,
  device_name TEXT,
  user_agent TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  last_used_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  expires_at TEXT NOT NULL,
  revoked INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS critical_results (
  id TEXT PRIMARY KEY,
  patient_ref TEXT,
  test_name TEXT NOT NULL,
  result_value TEXT NOT NULL,
  department TEXT,
  notified_to TEXT,
  read_back_by TEXT,
  read_back_at TEXT,
  sla_seconds INTEGER,
  status TEXT DEFAULT 'pending',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cold_chain_readings (
  id TEXT PRIMARY KEY,
  fridge_id TEXT NOT NULL,
  fridge_name TEXT NOT NULL,
  temp_c REAL NOT NULL,
  min_c REAL NOT NULL,
  max_c REAL NOT NULL,
  in_range INTEGER DEFAULT 1,
  recorded_by TEXT,
  recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sync_changes (
  cursor INTEGER PRIMARY KEY AUTOINCREMENT,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  action TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  actor_emp_id TEXT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- TechnoLabs v4.1 Security Gate, Visit Duration Logs & Dual-2FA Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS trusted_google_devices (
  gate_id TEXT PRIMARY KEY,
  device_id TEXT,
  device_name TEXT,
  google_sub TEXT,
  google_email TEXT,
  google_name TEXT,
  token_hash TEXT UNIQUE NOT NULL,
  emp_id TEXT,
  admin_bypass INTEGER DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  expires_at TEXT NOT NULL,
  revoked INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS visit_logs (
  visit_id TEXT PRIMARY KEY,
  google_email TEXT,
  google_name TEXT,
  emp_id TEXT,
  emp_name TEXT,
  device_id TEXT,
  device_name TEXT,
  user_agent TEXT,
  auth_method TEXT DEFAULT 'google_gate',
  started_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  ended_at TEXT,
  duration_seconds INTEGER DEFAULT 0,
  active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS staff_2fa (
  emp_id TEXT PRIMARY KEY,
  activated INTEGER DEFAULT 0,
  activated_at TEXT,
  email_otp_enabled INTEGER DEFAULT 0,
  totp_enabled INTEGER DEFAULT 0,
  totp_secret TEXT,
  backup_codes_json TEXT,
  linked_google_email TEXT,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
