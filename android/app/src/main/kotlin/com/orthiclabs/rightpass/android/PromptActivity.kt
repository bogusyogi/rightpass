package com.orthiclabs.rightpass.android

import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Base of the activities the system launches for the person to be verified: no screen of its own (see
 * `Theme.RightPass.Prompt`), a worker thread for the native calls and the network, and the single rule that a root key
 * never outlives the call it was released for.
 */
internal abstract class PromptActivity : AppCompatActivity() {
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()

    /** Runs [block] off the main thread. A task that arrives after the activity is gone is dropped. */
    protected fun background(block: () -> Unit) {
        try {
            worker.execute(block)
        } catch (e: RejectedExecutionException) {
            // The activity is finishing; nothing is waiting for the result.
        }
    }

    /** Runs [block] on the main thread unless the activity is already gone. */
    protected fun foreground(block: () -> Unit) {
        runOnUiThread {
            if (!isFinishing && !isDestroyed) block()
        }
    }

    protected fun tell(message: Int) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    /** Explains an unlock failure to the person where they need it (not enrolled), and says nothing for a cancel. */
    protected fun explain(failure: UnlockFailure) {
        if (failure == UnlockFailure.NOT_ENROLLED || failure == UnlockFailure.INVALIDATED) tell(R.string.not_set_up)
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }
}
