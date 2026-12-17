// A system-call filter for sandboxed Linux tasks, as the classic BPF program bubblewrap takes.
//
// Why: a mount hides sockets that are files. Abstract Unix sockets have no file; they belong to the network, which tasks
// share. On a desktop they include the X11 display, where any program can type into the others. The filter cannot see
// which socket a program is connecting to, so when there are abstract sockets to reach it refuses new Unix sockets
// altogether. Pairs, which programs use to talk to their own children, still work.
import { readFileSync } from 'node:fs';

interface Arch {
  audit: number;
  socket: number;
  /** add_key, request_key, keyctl: the kernel's own store of keys, shared with your session. */
  keys: number[];
}

const ARCHES: Partial<Record<NodeJS.Architecture, Arch>> = {
  x64: { audit: 0xc000003e, socket: 41, keys: [248, 249, 250] },
  arm64: { audit: 0xc00000b7, socket: 198, keys: [217, 218, 219] },
};
const IO_URING_SETUP = 425; // can open sockets without the calls a filter sees

const LOAD = 0x20;
const IF_EQUAL = 0x15;
const IF_AT_LEAST = 0x35;
const RETURN = 0x06;
const ALLOW = 0x7fff0000;
const refuse = (errno: number): number => 0x00050000 + errno;
const EPERM = 1;
const ENOSYS = 38;
const EAFNOSUPPORT = 97;

/** The filter for this machine, or null on a processor it is not written for. */
export function taskFilter(blockUnixSockets: boolean, arch: NodeJS.Architecture = process.arch): Buffer | null {
  const a = ARCHES[arch];
  if (!a) return null;
  const program: Array<[code: number, jumpTrue: number, jumpFalse: number, value: number]> = [
    [LOAD, 0, 0, 4], // which processor's calling convention
    [IF_EQUAL, 1, 0, a.audit],
    [RETURN, 0, 0, refuse(EPERM)], // 32-bit programs number their calls differently
    [LOAD, 0, 0, 0], // which call
  ];
  const refuseIf = (test: number, value: number, errno: number): void => void program.push([test, 0, 1, value], [RETURN, 0, 0, refuse(errno)]);
  if (arch === 'x64') refuseIf(IF_AT_LEAST, 0x40000000, EPERM); // the "x32" numbering of the same calls
  for (const call of [...a.keys, IO_URING_SETUP]) refuseIf(IF_EQUAL, call, ENOSYS);
  if (blockUnixSockets) {
    program.push([IF_EQUAL, 0, 3, a.socket], [LOAD, 0, 0, 16]); // its first argument, the kind of network
    refuseIf(IF_EQUAL, 1, EAFNOSUPPORT); // AF_UNIX
  }
  program.push([RETURN, 0, 0, ALLOW]);
  const out = Buffer.alloc(program.length * 8);
  program.forEach(([code, yes, no, value], i) => {
    out.writeUInt16LE(code, i * 8);
    out.writeUInt8(yes, i * 8 + 2);
    out.writeUInt8(no, i * 8 + 3);
    out.writeUInt32LE(value, i * 8 + 4);
  });
  return out;
}

/** Whether anything on this machine is listening on an abstract socket. If that cannot be told, assume so. */
export function abstractListeners(): boolean {
  try {
    // Num RefCount Protocol Flags Type St Inode Path; flag 0x10000 is "listening", "@" marks an abstract name
    return readFileSync('/proc/net/unix', 'utf8').split('\n').some((l) => {
      const f = l.trim().split(/\s+/);
      return f[7]?.startsWith('@') === true && (parseInt(f[3] as string, 16) & 0x10000) !== 0;
    });
  } catch {
    return true;
  }
}
