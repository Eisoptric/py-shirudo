type Mode = 'observe' | 'enforce' | 'off';
export type MethodRevision<F> = Readonly<{
  generation: number; mode: Mode; variant: number; active: number; implementation: F;
}>;
export class MethodSlot<F extends (this: any, ...args: any[]) => any> {
  constructor(original: F, ...variants: F[]);
  readonly entry: F;
  pin(): MethodRevision<F>;
  apply(generation: number, mode: Mode, variant: number, previous?: number): MethodRevision<F>;
}
