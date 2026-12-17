// The filter's decisions, worked out by a small interpreter, so both processors are checked on any machine. That the
// kernel agrees is checked in sandbox.test.ts, on Linux.
import { describe, expect, it } from 'vitest';
import { taskFilter } from './seccomp.js';

const ALLOW = 0x7fff0000;

function decide(filter: Buffer, call: { arch: number; nr: number; arg0?: number }): number {
  const data: Record<number, number> = { 0: call.nr, 4: call.arch, 16: call.arg0 ?? 0 };
  let acc = 0;
  for (let pc = 0; pc < filter.length / 8; pc++) {
    const at = pc * 8;
    const [code, yes, no, k] = [filter.readUInt16LE(at), filter.readUInt8(at + 2), filter.readUInt8(at + 3), filter.readUInt32LE(at + 4)];
    if (code === 0x20) acc = data[k]!;
    else if (code === 0x15) pc += acc === k ? yes : no;
    else if (code === 0x35) pc += acc >= k ? yes : no;
    else if (code === 0x06) return k;
    else throw new Error(`unknown instruction ${code}`);
  }
  throw new Error('fell off the end');
}

describe.each([
  { cpu: 'x64' as const, arch: 0xc000003e, socket: 41, socketpair: 53, read: 0, keyctl: 250 },
  { cpu: 'arm64' as const, arch: 0xc00000b7, socket: 198, socketpair: 199, read: 63, keyctl: 219 },
])('the filter on $cpu', ({ cpu, arch, socket, socketpair, read, keyctl }) => {
  const open = taskFilter(false, cpu)!;
  const shut = taskFilter(true, cpu)!;

  it('refuses new Unix sockets only when told to, and never other networks or pairs', () => {
    expect(decide(shut, { arch, nr: socket, arg0: 1 })).not.toBe(ALLOW);
    expect(decide(open, { arch, nr: socket, arg0: 1 })).toBe(ALLOW);
    for (const f of [open, shut]) {
      for (const family of [2, 10, 16]) expect(decide(f, { arch, nr: socket, arg0: family })).toBe(ALLOW);
      expect(decide(f, { arch, nr: socketpair, arg0: 1 })).toBe(ALLOW);
      expect(decide(f, { arch, nr: read, arg0: 1 })).toBe(ALLOW);
    }
  });

  it('always refuses the kernel key store, io_uring and calls numbered another way', () => {
    for (const f of [open, shut]) {
      expect(decide(f, { arch, nr: keyctl })).not.toBe(ALLOW);
      expect(decide(f, { arch, nr: 425 })).not.toBe(ALLOW);
      expect(decide(f, { arch: 0x40000003, nr: read })).not.toBe(ALLOW);
      if (cpu === 'x64') expect(decide(f, { arch, nr: 0x40000000 + socket, arg0: 1 })).not.toBe(ALLOW);
    }
  });
});

it('there is none for a processor it was not written for', () => {
  expect(taskFilter(true, 's390x')).toBeNull();
});
