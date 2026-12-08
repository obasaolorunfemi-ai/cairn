/** Every failure Cairn raises. The message names things (a task, a variable name, a file) and never carries a secret value. */
export class CairnError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'CairnError';
    this.code = code;
  }
}
