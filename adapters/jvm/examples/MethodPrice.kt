import dev.dependshirudo.runtime.MethodSlot
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType
import java.util.function.IntUnaryOperator

private fun body(fn: IntUnaryOperator): MethodHandle =
    MethodHandles.publicLookup().findVirtual(
        IntUnaryOperator::class.java, "applyAsInt",
        MethodType.methodType(Integer.TYPE, Integer.TYPE)
    ).bindTo(fn)

private class Cart(slot: MethodSlot) {
    private val unit = slot.entry()
    fun total(): Int = unit.invokeExact(7) as Int
}

fun main() {
    val slot = MethodSlot(body { it }, body { it * 2 }, body { it * 3 })
    val total = Cart(slot)::total
    check(total() == 7)
    slot.apply(1, "observe", 1)
    slot.apply(2, "enforce", 1)
    val pinned = slot.pin().body()
    check(total() == 14)
    slot.apply(3, "observe", 2)
    check(total() == 14)
    slot.apply(4, "enforce", 2)
    check(total() == 21 && (pinned.invokeExact(7) as Int) == 14)
    slot.apply(5, "off", 0)
    check(total() == 7)
    println("Kotlin typed JVM invoker, pin and withdrawal passed")
}
