// Server-side Next.js example. Import this in a server module only.
import { GuardSlot, type Decision } from './index.cjs';

type Product = Readonly<{ label: string }>;
type View = Readonly<{ available: boolean }>;

export function registerView(
  slot: GuardSlot,
  render: (item: Product) => Promise<View>,
  record: (event: Decision) => void,
): (item: Product) => Promise<View> {
  return slot.wrap(render, {
    label: item => item.label,
    onBlocked: async () => ({ available: false }),
    onDecision: record,
  });
}
