import type { CaptureDevicesResponse, CapturedPacket, CaptureStatus } from '../daemon/messages';
import { pick } from './pick';

export interface CapturedPacketDto {
  captureId: string;
  sequence: number;
  timestampUs: number;
  capturedLength: number;
  originalLength: number;
  linkLayer: number;
  protocol: string;
  source: string;
  destination: string;
  sourcePort: number;
  destinationPort: number;
  info: string;
  /**
   * Raw bytes. A typed array crosses IPC as one block, where a `number[]` is
   * cloned element by element (many times the CPU and wire size).
   */
  data: Uint8Array;
}

export function packetToDto(captureId: string, p: CapturedPacket): CapturedPacketDto {
  return {
    captureId,
    sequence: p.sequence,
    timestampUs: p.timestampUs,
    capturedLength: p.capturedLength,
    originalLength: p.originalLength,
    linkLayer: p.linkLayer,
    protocol: p.protocol,
    source: p.source,
    destination: p.destination,
    sourcePort: p.sourcePort,
    destinationPort: p.destinationPort,
    info: p.info,
    // A copy, not a view: the decoded message's bytes share protobufjs's read buffer.
    data: new Uint8Array(p.data),
  };
}

export function captureStatusToDto(s: CaptureStatus) {
  return pick(s, [
    'captureId',
    'state',
    'active',
    'packets',
    'bytes',
    'droppedPackets',
    'filteredPackets',
    'elapsedSeconds',
    'deviceName',
    'appName',
    'message',
  ] as const);
}

export function captureDevicesToDto(r: CaptureDevicesResponse) {
  return {
    devices: r.devices.map((d) =>
      pick(d, ['name', 'description', 'addresses', 'loopback'] as const),
    ),
    available: r.available,
    message: r.message,
  };
}
