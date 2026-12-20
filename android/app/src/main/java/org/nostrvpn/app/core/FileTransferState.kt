package org.nostrvpn.app.core

data class TransferFileState(val name: String, val sizeBytes: Long, val localPath: String?)
data class FileTransferState(
    val id: String,
    val peerNpub: String,
    val peerName: String,
    val isSender: Boolean,
    val files: List<TransferFileState>,
    val status: String,
    val transferredBytes: Long,
    val totalBytes: Long,
    val error: String?,
) {
    val dismissible: Boolean
        get() = id.isNotBlank() && (status == "failed" || status == "cancelled" || status == "declined")
}

internal fun AppState.withoutDismissedTransfers(ids: Set<String>): AppState {
    if (ids.isEmpty() || fileTransfers.isEmpty()) return this
    return copy(fileTransfers = fileTransfers.filterNot { it.dismissible && it.id in ids })
}
