import { describe, expect, it } from 'bun:test';
import path from 'node:path';
import { applicationHistoryToDto } from '../dto/application-history';
import { DECISIONS, signerChangeToDto } from '../dto/signer-changes';
import { SETTINGS_FIELDS } from '../dto/settings';
import { activeApplicationsToDto, statsToDto } from '../dto/stats';
import { domainLookupToDto, logsPageToDto } from '../dto/records';
import type { UnaryRpcs } from './messages';
import { loadService, type AnyMethod } from './proto';

const PROTO = path.resolve(
  import.meta.dir,
  '../../../../antiwire-rs/crates/antiwire-proto/proto/antiwire.proto',
);
const service = await loadService(PROTO);

/** Encodes `response` as the daemon would and decodes it as the client does. */
function roundTrip<M extends keyof UnaryRpcs>(method: M, response: object): UnaryRpcs[M][1] {
  const def = service[method] as AnyMethod;
  return def.responseDeserialize(def.responseSerialize(response)) as UnaryRpcs[M][1];
}

describe('proto decoding', () => {
  it('has every method the client calls', () => {
    const methods: (keyof UnaryRpcs)[] = ['GetStats', 'LookupDomain', 'UpdateSettings'];
    for (const method of methods) expect(service[method]).toBeDefined();
    for (const stream of ['StreamNotifications', 'StreamCapturedPackets', 'DownloadCapture']) {
      expect(service[stream]?.responseStream).toBe(true);
    }
  });

  it('leaves unset optionals out, as a legacy daemon sends them', () => {
    const decoded = roundTrip('GetStats', { totalBytesSent: 1, activeConnectionsCount: 9 });
    expect(decoded.activeConnectionsAvailable).toBeUndefined();
    const dto = statsToDto(decoded);
    expect('activeConnectionsAvailable' in dto).toBe(false);
    expect('activeApplications' in dto).toBe(false);
    expect('databaseSizeBytes' in dto).toBe(false);
    expect(dto.activeConnections).toBe(9);
    expect(dto.daemonVersion).toBe('');
  });

  it('keeps an optional that is explicitly false', () => {
    const dto = statsToDto(
      roundTrip('GetStats', { activeConnectionsAvailable: false, activeApplicationsCount: 0 }),
    );
    expect(dto.activeConnectionsAvailable).toBe(false);
    expect(dto.activeApplications).toBe(0);
    expect(statsToDto(roundTrip('GetStats', { databaseSizeBytes: 12_345 })).databaseSizeBytes).toBe(
      12_345,
    );
  });

  it('decodes enums by name and an absent message as null', () => {
    const dto = domainLookupToDto(
      roundTrip('LookupDomain', { outcome: 'LOOKUP_OUTCOME_RATE_LIMITED', detail: 'slow down' }),
    );
    expect(dto).toEqual({ outcome: 'rate_limited', registration: null, detail: 'slow down' });
    expect(domainLookupToDto(roundTrip('LookupDomain', {})).outcome).toBe('found');
  });

  it('reads an application history, and every status the proto has', () => {
    const history = {
      appName: 'app',
      appPath: 'C:\\new\\app.exe',
      firstSeen: 10,
      locations: [{ appPath: 'C:\\new\\app.exe', firstSeen: 10, lastSeen: 20 }],
      signaturesSupported: true,
      sameName: [{ appId: 7, appPath: 'D:\\app.exe', firstSeen: 30 }],
    };
    const statuses = [
      'UNSPECIFIED',
      'VERIFIED',
      'EXPIRED',
      'UNSIGNED',
      'AD_HOC',
      'INVALID',
      'UNTRUSTED',
      'DISTRUSTED',
    ];
    const signatures = statuses.map((_, status) => ({
      appPath: 'C:\\new\\app.exe',
      status,
      signer: 'Example Ltd',
      firstSeen: 10,
      lastSeen: 20,
    }));
    const { appName, appPath, ...lists } = history;
    expect(
      applicationHistoryToDto(roundTrip('GetApplicationHistory', { ...history, signatures })),
    ).toEqual({
      ...lists,
      applicationName: appName,
      applicationPath: appPath,
      signatures: signatures.map((signature, status) => ({
        ...signature,
        status: status === 0 ? 'unknown' : statuses[status]!.toLowerCase(),
      })),
    });
  });

  it('reads what a connection came from, and every kind of script the proto has', () => {
    const kinds = ['file', 'file', 'module', 'task', 'package', 'inline'];
    const script = { name: 'test.mjs', path: 'C:\\work\\test.mjs', runtime: 'bun' };
    const signers = { scriptSigner: '', programSigner: 'Example Ltd' };
    const parent = { name: 'pwsh.exe', path: 'C:\\pwsh.exe', script: 'a.ps1', signer: 'Shell' };
    const origins = kinds.map((_, kind) => ({
      script: { ...script, kind },
      ...signers,
      programSignatureStatus: 1,
      parents: [{ ...parent, signatureStatus: 3 }],
    }));
    const sent = origins.map((_, at) => ({ origin: at + 1 }));
    const page = roundTrip('GetConnectionLogs', { logs: [...sent, {}], origins });
    expect(logsPageToDto(page).logs.map((log) => log.origin)).toEqual([
      ...kinds.map((kind) => ({
        script: { ...script, kind },
        ...signers,
        scriptSignatureStatus: 'unknown',
        programSignatureStatus: 'verified',
        parents: [{ ...parent, signatureStatus: 'unsigned' }],
      })),
      null,
    ]);
  });

  it('reads an active application with what each of its scripts does', () => {
    const traffic = {
      connectionCount: 3,
      downloadRate: 1_500,
      uploadRate: 20,
      topDestinations: ['a.example'],
      destinationCount: 2,
      newestOpenedAt: 1_700_000_000,
    };
    const app = { appName: 'Bun', appPath: 'C:\\bun.exe', ...traffic };
    const script = { name: 'test.mjs', path: 'C:\\work\\test.mjs', runtime: 'bun' };
    const reply = roundTrip('GetActiveApplications', {
      applications: [
        { ...app, scripts: [{ ...traffic, script: { ...script, kind: 1 } }, traffic] },
      ],
      available: true,
    });
    expect(activeApplicationsToDto(reply)).toEqual({
      applications: [
        {
          ...app,
          scripts: [
            { ...traffic, script: { ...script, kind: 'file' } },
            { ...traffic, script: null },
          ],
        },
      ],
      available: true,
    });
  });

  it('reads a changed signer, and every state the proto has', () => {
    const change = {
      id: 5,
      revision: 2,
      appName: 'app',
      appPath: 'C:\\app.exe',
      previousSigner: 'Example Ltd',
      previousAcceptedAt: 10,
      previousAcceptedByUser: true,
      foundSigner: '',
      sha256: 'ab',
      certain: true,
      firstSeen: 20,
      lastSeen: 30,
      allowRulesHere: 1,
      allowRulesOfOthers: 2,
      canBlock: true,
      neverBlock: true,
    };
    const states = ['unknown', 'open', 'accepted', 'acknowledged', 'past'];
    const blocks = ['none', 'installed', 'failed', 'inactive', 'unknown'];
    const sent = states.map((_, state) => ({
      ...change,
      state,
      block: state,
      previousStatus: 1,
      foundStatus: 3,
    }));
    const { changes } = roundTrip('GetSignerChanges', { changes: sent });
    expect(changes.map(signerChangeToDto)).toEqual(
      states.map((state, index) => ({
        ...change,
        state,
        block: blocks[index],
        previousStatus: 'verified',
        foundStatus: 'unsigned',
      })),
    );
  });

  it('sends each decision on a changed signer by a name the proto has', () => {
    const { requestSerialize, requestDeserialize } = service.DecideSignerChange as AnyMethod;
    for (const decision of Object.values(DECISIONS)) {
      const request = { id: 5, revision: 2, decision, giveAllowRules: true };
      expect(requestDeserialize(requestSerialize(request))).toEqual(request);
    }
  });

  it('knows every field the settings messages share', () => {
    const settings = Object.fromEntries(
      Object.entries(SETTINGS_FIELDS).map(([name, kind]) => [
        name,
        kind === 'bool' ? true : kind === 'u32' ? 7 : `v-${name}`,
      ]),
    );
    const update = service.UpdateSettings as AnyMethod;
    const decodedRequest = update.requestDeserialize(update.requestSerialize(settings)) as Record<
      string,
      unknown
    >;
    const decodedResponse = roundTrip('GetSettings', settings);
    for (const name of Object.keys(SETTINGS_FIELDS)) {
      expect([name, decodedRequest[name]]).toEqual([name, settings[name]]);
      expect([name, decodedResponse[name]]).toEqual([name, settings[name]]);
    }
  });
});
