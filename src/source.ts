/** Where secret values come from. Cairn core never writes them anywhere; a source hands them over one name at a time. */
export interface SecretSource {
  get(name: string): Promise<string | undefined>;
}

/** For tests and for embedding Cairn in a program that already holds the values in memory. */
export function memorySource(values: Record<string, string>): SecretSource {
  return { get: async (name) => values[name] };
}
