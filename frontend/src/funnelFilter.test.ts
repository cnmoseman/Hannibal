import { describe, it, expect } from 'vitest';
import { nodeMatchesFilter } from './funnelFilter';
import type { FunnelNode } from './api';

// Minimal node factory — only the fields nodeMatchesFilter reads matter here.
const node = (over: Partial<FunnelNode>): FunnelNode => ({
  value: 'host.example.com', ntype: 'host', stage: 'liveness', selected: false, alive: true,
  eliminated_stage: null, eliminated_reason: '', ...over,
});

describe('nodeMatchesFilter', () => {
  it('matches every row on a blank or whitespace query', () => {
    const n = node({});
    expect(nodeMatchesFilter(n, '')).toBe(true);
    expect(nodeMatchesFilter(n, '   ')).toBe(true);
  });

  it('matches a substring of the host value, case-insensitively', () => {
    const n = node({ value: 'admin.corp.io' });
    expect(nodeMatchesFilter(n, 'ADMIN')).toBe(true);
    expect(nodeMatchesFilter(n, 'corp')).toBe(true);
    expect(nodeMatchesFilter(n, 'nope')).toBe(false);
  });

  it('matches title, server and tech stack', () => {
    const n = node({ title: 'Grafana', server: 'nginx/1.25', technologies: ['React', 'Cloudflare'] });
    expect(nodeMatchesFilter(n, 'grafana')).toBe(true);
    expect(nodeMatchesFilter(n, 'nginx')).toBe(true);
    expect(nodeMatchesFilter(n, 'react')).toBe(true);
  });

  it('matches the HTTP status rendered as text', () => {
    expect(nodeMatchesFilter(node({ http_status: 403 }), '403')).toBe(true);
    expect(nodeMatchesFilter(node({ http_status: 200 }), '403')).toBe(false);
    // A node with no status must not blow up or accidentally match.
    expect(nodeMatchesFilter(node({ http_status: undefined }), '403')).toBe(false);
  });

  it('matches the resolved IP and PTR, not only the host value', () => {
    // Regression: a domain that resolves to a 192.x address must surface on a "192" query,
    // not just bare-IP rows whose value IS the address.
    const n = node({ value: 'portal.barca-logistics.example', ip: '192.0.2.20', ptr: 'edge-20.cdn.example' });
    expect(nodeMatchesFilter(n, '192')).toBe(true);
    expect(nodeMatchesFilter(n, '192.0.2.20')).toBe(true);
    expect(nodeMatchesFilter(n, 'edge-20')).toBe(true);
    expect(nodeMatchesFilter(n, '10.0')).toBe(false);
  });

  it('matches site type, owner and stage', () => {
    const n = node({ operator_type: 'Login Portal', net_org: 'Acme Corp', stage: 'fingerprint' });
    expect(nodeMatchesFilter(n, 'login')).toBe(true);
    expect(nodeMatchesFilter(n, 'acme')).toBe(true);
    expect(nodeMatchesFilter(n, 'fingerprint')).toBe(true);
  });
});
