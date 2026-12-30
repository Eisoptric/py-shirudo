import { MethodSlot } from "./method.cjs";

type Product = Readonly<{ cents: number }>;
type Calculate = (item: Product) => Promise<number>;

let finish!: () => void;
const pending = new Promise<void>(resolve => { finish = resolve; });
const slot = new MethodSlot<Calculate>(
  async item => item.cents,
  async item => { await pending; return item.cents * 2; },
  async item => item.cents * 3,
);

class Cart {
  private readonly unit = slot.entry;
  total(item: Product) { return this.unit(item); }
}
const cart = new Cart();
const total = cart.total.bind(cart);
const product = { cents: 7 };
const check = (ok: boolean) => { if (!ok) throw new Error("Unexpected revision"); };
check(await total(product) === 7);
slot.apply(1, "observe", 1);
slot.apply(2, "enforce", 1);
const started = total(product);
slot.apply(3, "observe", 2);
slot.apply(4, "enforce", 2);
check(await total(product) === 21);
finish();
check(await started === 14);
slot.apply(5, "off", 0);
check(await total(product) === 7);
console.log("TypeScript method, async pin and withdrawal passed");
