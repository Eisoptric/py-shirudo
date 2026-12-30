export type Mode = 'off' | 'observe' | 'enforce';
export type Update = Readonly<
  {generation: number} & (
    {mode: 'off'; limit: 0; prefix: '-'} |
    {mode: 'observe' | 'enforce'; limit: number; prefix: string}
  )
>;
export type Decision = Readonly<{
  generation: number;
  mode: Mode;
  decision: 'pass' | 'would_block' | 'blocked';
}>;
export type Snapshot = Update & {
  readonly decide: (label: string) => Decision;
  readonly invoke: <R>(
    label: string,
    original: () => R,
    onBlocked: (record: Decision) => R,
    onDecision?: (record: Decision) => void,
  ) => R;
};
export class GuardSlot {
  pin(): Snapshot;
  apply(update: Update): Snapshot;
  wrap<T, Args extends unknown[], R>(
    original: (this: T, ...args: Args) => R,
    handlers: {
      label: (this: T, ...args: Args) => string;
      onBlocked: (this: T, decision: Decision, ...args: Args) => R;
      onDecision?: (record: Decision) => void;
    }
  ): (this: T, ...args: Args) => R;
}
