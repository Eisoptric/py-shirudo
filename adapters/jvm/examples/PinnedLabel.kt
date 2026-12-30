import dev.dependshirudo.runtime.GuardSlot
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine
import kotlin.coroutines.suspendCoroutine

// Local synthetic example. Capture at entry, before the coroutine suspends.
private suspend fun label(slot: GuardSlot, save: (Continuation<String>) -> Unit): String {
    val snapshot = slot.pin()
    val word = suspendCoroutine<String> { save(it) }
    val decision = snapshot.evaluate(word)
    check(decision.generation() == 1)
    check(decision.verdict() == GuardSlot.Verdict.WOULD_BLOCK)
    return decision.invoke<String, RuntimeException> { word }
}

fun main() {
    val slot = GuardSlot()
    slot.apply(1, GuardSlot.Mode.OBSERVE, 3, "Tag")
    var pending: Continuation<String>? = null
    var finished: Result<String>? = null
    val call: suspend () -> String = { label(slot) { pending = it } }
    call.startCoroutine(object : Continuation<String> {
        override val context = EmptyCoroutineContext
        override fun resumeWith(result: Result<String>) { finished = result }
    })
    check(finished == null)
    slot.apply(2, GuardSlot.Mode.ENFORCE, 3, "Tag")
    check(slot.pin().evaluate("Tag").verdict() == GuardSlot.Verdict.BLOCKED)
    pending!!.resumeWith(Result.success("Tag"))
    check(finished!!.getOrThrow() == "Tag")
    slot.apply(3, GuardSlot.Mode.OFF, 0, "-")
    check(slot.pin().evaluate("Tag").verdict() == GuardSlot.Verdict.PASS)
    println("Kotlin coroutine pinned snapshot and withdrawal passed")
}
