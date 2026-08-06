export interface Scope {
  cidrs: string[];
  ips: string[];
  domains: string[];
  time_window: { start: string; end: string } | null;
  current_phase?: string;
  engagement_type?: string;
  engagement_brief?: string;
  tools?: string[];
  auto_config?: {
    credentials?: { username: string; password: string }[];
    username_wordlist?: string;
    password_wordlist?: string;
    login_url?: string;
    ad_domain?: string;
    ports?: string;
    authenticated?: boolean;
  };
  phishing?: PhishingConfig;
}

export interface PhishingCampaignMetrics {
  total?: number;
  sent?: number;
  opened?: number;
  clicked?: number;
  submitted_data?: number;
  reported?: number;
  error?: number;
}

export interface PhishingCampaign {
  id: string;
  name: string;
  gophish_id?: number | null;
  status?: string;
  metrics?: PhishingCampaignMetrics;
}

// Authorized phishing-simulation config. Permitted only on pentest/red_team
// engagements; campaigns require the authorization artifacts (see safeguards.phishing_gate).
export interface PhishingConfig {
  authorized?: boolean;
  sow_reference?: string;
  authorized_by?: string;
  roe_document?: string;
  campaigns?: PhishingCampaign[];
}

export interface Engagement {
  id: string;
  name: string;
  description: string | null;
  scope: Scope;
  status: string;
  current_phase: string;
  created_at: string;
  updated_at: string;
}

export interface AuditEntry {
  id: number;
  engagement_id: string;
  event_type: string;
  agent_name: string | null;
  command: string | null;
  target: string | null;
  output: string | null;
  exit_code: number | null;
  source_ip: string | null;
  timestamp: string;
}


export interface ChatMessage {
  // Stable identity for each message. Added so a message keeps the same React key
  // across streaming settle and across two concurrent views (tab + side panel)
  // that render the SAME conversation — array-index keys collide when two surfaces
  // append at once. Old persisted messages are backfilled on load (chatThreads.ts).
  id: string;
  ts: number;
  role: 'user' | 'assistant';
  content: string;
  streaming?: boolean;
  auditEntries?: AuditEntry[];
}

export interface CommandOutput {
  command: string;
  output: string;
  status: 'running' | 'done' | 'blocked';
}
