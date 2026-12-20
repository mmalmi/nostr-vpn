package org.nostrvpn.app.core

import org.junit.Assert.assertEquals
import org.junit.Test

class FileTransferDismissalTest {
    @Test
    fun onlyDismissedTerminalRowsStayHiddenWhenStateReloads() {
        val failed = FileTransferState("old", "peer", "", true, emptyList(), "failed", 0, 10, null)
        val later = failed.copy(id = "new")
        val dismissed = setOf(failed.id)

        for (status in listOf("failed", "cancelled", "declined")) {
            val state = AppState(fileTransfers = listOf(failed.copy(status = status), later))
            assertEquals(listOf(later), state.withoutDismissedTransfers(dismissed).fileTransfers)
        }
        for (status in listOf("queued", "offered", "transferring", "paused", "completed")) {
            val state = AppState(fileTransfers = listOf(failed.copy(status = status)))
            assertEquals(state, state.withoutDismissedTransfers(dismissed))
        }
    }
}
