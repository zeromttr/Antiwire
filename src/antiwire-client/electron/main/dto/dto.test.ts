import { describe, expect, it } from 'bun:test';
import type { NotificationEvent, Origin, TrafficEvent } from '../daemon/messages';
import { eventId, eventToDto, parseAlertId } from './alerts';
import { applicationHistoryToDto, signatureStatusName } from './application-history';
import {
  logRequest,
  logsToCsv,
  logsToJson,
  logToDto,
  logsPageToDto,
  neutralizeFormula,
  outcomeName,
  type ConnectionLogDto,
} from './records';
import { SETTINGS_FIELDS, settingsSchema, settingsToDto, settingsToRequest } from './settings';
import { updateStateName, updateStatusToDto } from './updates';

describe('alert ids', () => {
  it('numeric ids address daemon alerts', () => {
    expect(parseAlertId('42')).toEqual({ kind: 'database', id: 42 });
    expect(parseAlertId('0')).toEqual({ kind: 'database', id: 0 });
  });

  it('synthetic marker ids are dismissed locally', () => {
    // The lag marker is emitted with `id: 0`, rendered as `<timestamp>-<TYPE>`.
    const id = eventId({ id: 0, timestamp: 1_700_000_000, type: 'NOTIFICATIONS_LAGGED' });
    expect(id).toBe('1700000000-NOTIFICATIONS_LAGGED');
    expect(parseAlertId(id)).toEqual({ kind: 'local' });
  });

  it('malformed ids are rejected', () => {
    for (const bad of ['nope', '-LAGGED', '1700000000-', '']) expect(parseAlertId(bad)).toBeNull();
  });

  it('maps severities onto the UI tones', () => {
    const base: NotificationEvent = {
      id: 7,
      type: 'AI_ALERT',
      title: 't',
      message: 'm',
      timestamp: 5,
      severity: 'CRITICAL',
    };
    expect(eventToDto(base)).toEqual({
      id: '7',
      title: 't',
      body: 'm',
      severity: 'bad',
      timestamp: '5',
      tag: 'AI_ALERT',
    });
    expect(eventToDto({ ...base, severity: 'WARNING' }).severity).toBe('warn');
    expect(eventToDto({ ...base, severity: 'SUCCESS' }).severity).toBe('ok');
    expect(eventToDto({ ...base, severity: 'INFO' }).severity).toBe('info');
  });

  it('shows a high alert as serious, except the one raised for each blocked connection', () => {
    const high = (type: string) =>
      eventToDto({ id: 7, type, title: 't', message: 'm', timestamp: 5, severity: 'HIGH' });
    for (const type of [
      'FIREWALL_ENFORCEMENT',
      'DNS_ENFORCEMENT_INCOMPLETE',
      'SYSTEM_SERVICE_IMPERSONATION',
    ]) {
      expect(high(type).severity).toBe('bad');
    }
    expect(high('MALICIOUS_FLOW').severity).toBe('info');
  });
});

const event: TrafficEvent = {
  timestamp: 3,
  appName: 'app',
  appPath: 'C:\\app.exe',
  protocol: 'TCP',
  srcIp: '10.0.0.1',
  srcPort: 5000,
  dstIp: '1.1.1.1',
  dstPort: 443,
  dstDomain: 'example.com',
  dstDomainInferred: false,
  bytesSent: 1,
  bytesReceived: 2,
  action: 'ALLOWED',
  lastSeen: 4,
  countryCode: 'US',
  isp: 'isp',
  blocklistNames: [],
  id: 9,
  closedAt: 0,
  isActive: true,
  appId: 12,
  origin: 0,
};

const script = {
  name: '=test.mjs',
  path: 'C:\\work\\=test.mjs',
  runtime: 'bun',
  kind: 'SCRIPT_KIND_FILE',
};

const origin: Origin = {
  script,
  scriptSignatureStatus: 'SIGNATURE_STATUS_UNSPECIFIED',
  scriptSigner: '',
  programSignatureStatus: 'SIGNATURE_STATUS_VERIFIED',
  programSigner: 'Oven',
  parents: [
    {
      name: 'pwsh.exe',
      path: 'C:\\pwsh.exe',
      script: 'build.ps1',
      signatureStatus: 'SIGNATURE_STATUS_AD_HOC',
      signer: '',
    },
  ],
};

describe('connection logs', () => {
  const page = (logs: TrafficEvent[], origins: Origin[]) =>
    logsPageToDto({ logs, origins, totalCount: logs.length, blockedCount: 0 }).logs;

  it('names what a connection came from, and forwards nothing else the daemon may add', () => {
    const extra = { commandLine: 'bun test.mjs --token secret' };
    const parents = origin.parents.map((parent) => ({ ...parent, ...extra }));
    const sent = { ...origin, ...extra, script: { ...script, ...extra }, parents };
    const plain = { ...origin, script: null, parents: [] };
    const rows = page(
      [{ ...event, origin: 2 }, event, { ...event, origin: 1 }, { ...event, origin: 9 }],
      [plain, sent],
    );
    expect(rows[0].origin).toEqual({
      ...origin,
      script: { ...script, kind: 'file' },
      scriptSignatureStatus: 'unknown',
      programSignatureStatus: 'verified',
      parents: [{ ...origin.parents[0], signatureStatus: 'ad_hoc' }],
    });
    expect(rows[1].origin).toBeNull();
    expect(rows[2].origin).toMatchObject({ script: null, programSigner: 'Oven' });
    expect(rows[3].origin).toBeNull();
  });

  it('exports the script, with formulas in its name defused', () => {
    const row = logsToCsv(page([{ ...event, origin: 1 }], [origin])).split('\n')[1];
    expect(row.endsWith(",false,'=test.mjs,file,C:\\work\\=test.mjs")).toBe(true);
  });

  it('carries the source port and the application', () => {
    expect(logToDto(event, []).sourcePort).toBe(5000);
    expect(logToDto(event, []).applicationId).toBe(12);
  });

  it('lets close evidence win over liveness', () => {
    expect(logToDto(event, []).isActive).toBe(true);
    expect(logToDto({ ...event, closedAt: 10 }, []).isActive).toBe(false);
  });

  it('fills unset filters like the Rust request', () => {
    const request = logRequest({ limit: 10 });
    expect(request.orderBy).toBe('last_seen');
    expect(request.sortDescending).toBe(true);
    expect(request.appId).toBe(0);
  });

  it('neutralizes formulas', () => {
    expect(neutralizeFormula('plain')).toBe('plain');
    expect(neutralizeFormula('=1+1')).toBe("'=1+1");
    expect(neutralizeFormula('@SUM(A1)')).toBe("'@SUM(A1)");
    // Leading white space does not hide a formula from a spreadsheet that trims it.
    expect(neutralizeFormula(' =1+1')).toBe("' =1+1");
    expect(neutralizeFormula('\n=HYPERLINK("http://e")')).toBe('\'\n=HYPERLINK("http://e")');
    expect(neutralizeFormula('\t-1')).toBe("'\t-1");
    expect(neutralizeFormula('a = b')).toBe('a = b');
    expect(neutralizeFormula('example.com')).toBe('example.com');
  });

  it('quotes awkward CSV values', () => {
    const log: ConnectionLogDto = {
      ...logToDto(event, []),
      applicationName: 'evil",1,"x',
      domain: '=HYPERLINK("http://e")',
      action: 'allow',
    };
    const lines = logsToCsv([log]).split('\n');
    expect(lines[0]).toBe(
      'application,domain,source_ip,destination_ip,port,protocol,action,bytes_sent,bytes_received,timestamp,country,domain_inferred,script,script_kind,script_path',
    );
    expect(lines[1]).toBe(
      '"evil"",1,""x","\'=HYPERLINK(""http://e"")",10.0.0.1,1.1.1.1,443,TCP,allow,1,2,3,US,false,,,',
    );
  });

  it('exports JSON with the fields in order, indented', () => {
    const json = logsToJson([logToDto(event, [])]);
    expect(Object.keys(JSON.parse(json)[0])).toEqual([
      'id',
      'closedAt',
      'isActive',
      'applicationName',
      'applicationPath',
      'domain',
      'domainInferred',
      'sourceIp',
      'destinationIp',
      'port',
      'protocol',
      'action',
      'bytesSent',
      'bytesReceived',
      'timestamp',
      'lastSeen',
      'countryCode',
      'blocklistNames',
      'scriptRun',
    ]);
    expect(json.startsWith('[\n  {\n    "id": 9,')).toBe(true);
  });

  it('exports what led to a connection as JSON only where it was a script', () => {
    const rows = page(
      [
        { ...event, origin: 1 },
        { ...event, origin: 2 },
      ],
      [origin, { ...origin, script: null }],
    );
    const exported = JSON.parse(logsToJson(rows)) as { scriptRun: unknown }[];
    expect(exported.map((row) => row.scriptRun)).toEqual([rows[0].origin, null]);
  });
});

describe('application history', () => {
  it('forwards the fields it names and nothing else the daemon may add', () => {
    const extra = { added: 'later' };
    const dto = applicationHistoryToDto({
      appName: 'app',
      appPath: 'C:\\new\\app.exe',
      firstSeen: 1,
      locations: [{ appPath: 'C:\\new\\app.exe', firstSeen: 1, lastSeen: 2, ...extra }],
      signatures: [
        {
          appPath: 'C:\\new\\app.exe',
          status: 'SIGNATURE_STATUS_VERIFIED',
          signer: 'Example Ltd',
          firstSeen: 3,
          lastSeen: 4,
          ...extra,
        },
      ],
      signaturesSupported: true,
      sameName: [{ appId: 7, appPath: 'D:\\app.exe', firstSeen: 5, ...extra }],
      ...extra,
    });
    expect(dto).toEqual({
      applicationName: 'app',
      applicationPath: 'C:\\new\\app.exe',
      firstSeen: 1,
      locations: [{ appPath: 'C:\\new\\app.exe', firstSeen: 1, lastSeen: 2 }],
      signatures: [
        {
          appPath: 'C:\\new\\app.exe',
          signer: 'Example Ltd',
          firstSeen: 3,
          lastSeen: 4,
          status: 'verified',
        },
      ],
      signaturesSupported: true,
      sameName: [{ appId: 7, appPath: 'D:\\app.exe', firstSeen: 5 }],
    });
  });

  it('never reads a status it does not know as a verified one', () => {
    expect(signatureStatusName('SIGNATURE_STATUS_AD_HOC')).toBe('ad_hoc');
    expect(signatureStatusName('SIGNATURE_STATUS_UNSPECIFIED')).toBe('unknown');
    expect(signatureStatusName(99)).toBe('unknown');
  });
});

describe('enum names', () => {
  it('names lookup outcomes, defaulting unknown values to found', () => {
    expect(outcomeName('LOOKUP_OUTCOME_INVALID_DOMAIN')).toBe('invalid_domain');
    expect(outcomeName(99)).toBe('found');
  });

  it('names update states, defaulting to unknown', () => {
    expect(updateStateName('UPDATE_STATE_UP_TO_DATE')).toBe('up_to_date');
    expect(updateStateName('UPDATE_STATE_UNKNOWN')).toBe('unknown');
    expect(updateStateName(42)).toBe('unknown');
  });
});

describe('update status', () => {
  const base = {
    state: 'UPDATE_STATE_UP_TO_DATE',
    currentVersion: '0.3.0',
    availableVersion: '',
    notes: '',
    detail: '',
    channel: 'beta',
    lastCheckedAt: 1_700_000_000,
    checkError: '',
  };

  it('carries the channel, the last check and this client', () => {
    expect(updateStatusToDto(base, '0.3.0')).toMatchObject({
      state: 'up_to_date',
      channel: 'beta',
      lastCheckedAt: 1_700_000_000,
      checkError: '',
      clientVersion: '0.3.0',
    });
  });

  it('carries the download progress, and none from a daemon that does not send it', () => {
    const installStage = 'INSTALL_STAGE_DOWNLOADING';
    expect(
      updateStatusToDto({ ...base, installStage, downloadedBytes: 42, totalBytes: 100 }, '0.3.0'),
    ).toMatchObject({ downloading: true, downloadedBytes: 42, totalBytes: 100 });
    expect(updateStatusToDto(base, '0.3.0')).toMatchObject({
      downloading: false,
      downloadedBytes: 0,
      totalBytes: 0,
    });
  });

  it('reads a daemon from before channels as stable and never checked', () => {
    const old = { ...base, channel: '', lastCheckedAt: undefined, checkError: undefined };
    expect(updateStatusToDto(old as unknown as typeof base, '0.3.0')).toMatchObject({
      channel: 'stable',
      lastCheckedAt: 0,
      checkError: '',
    });
  });
});

describe('settings', () => {
  it('keeps secrets write-only and what the daemon reports read-only', () => {
    // A decoded response has every field, defaulted.
    const defaults = Object.fromEntries(
      Object.entries(SETTINGS_FIELDS).map(([name, kind]) => [
        name,
        kind === 'bool' ? false : kind === 'u32' ? 0 : '',
      ]),
    );
    const dto = settingsToDto({
      ...defaults,
      notifyEveryConnection: true,
      aiApiKeySet: true,
      windivertSupported: true,
      signaturesSupported: true,
      hostsBlocklistLastUpdated: '2026-01-01',
    });
    expect(dto.clearAiApiKey).toBe(false);
    expect(dto.aiApiKeySet).toBe(true);
    expect(dto.windivertSupported).toBe(true);
    expect(dto.signaturesSupported).toBe(true);
    expect(dto.hostsBlocklistLastUpdated).toBe('2026-01-01');

    const parsed = settingsSchema.parse({ ...dto, clearSiemAuthToken: true, extra: 'dropped' });
    const request = settingsToRequest(parsed);
    expect(request.clearSiemAuthToken).toBe(true);
    expect('hostsBlocklistLastUpdated' in request).toBe(false);
    expect('aiApiKeySet' in request).toBe(false);
    expect('windivertSupported' in request).toBe(false);
    expect('signaturesSupported' in request).toBe(false);
    expect('extra' in request).toBe(false);
  });
});
