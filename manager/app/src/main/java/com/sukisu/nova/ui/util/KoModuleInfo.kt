package com.sukisu.nova.ui.util

import android.content.Context
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream

/** Kernel modules are small; refuse to slurp a mistyped huge file. */
private const val MAX_KO_BYTES = 32 * 1024 * 1024

/**
 * Kernel release recorded in a kernel module's `.modinfo` section
 * (`vermagic=<release> ...`). The value is the `uname -r` string the module
 * was built against, which is what the loader compares before insmod.
 */
fun readKoVermagic(context: Context, uri: Uri): String? = runCatching {
    context.contentResolver.openInputStream(uri)?.use { readAtMost(it, MAX_KO_BYTES) }
}.getOrNull()?.let(::parseKoVermagic)

fun readKoVermagic(file: File): String? = runCatching {
    if (file.isFile && file.length() in 1L..MAX_KO_BYTES.toLong()) file.readBytes() else null
}.getOrNull()?.let(::parseKoVermagic)

private fun readAtMost(input: InputStream, limit: Int): ByteArray {
    val output = ByteArrayOutputStream()
    val chunk = ByteArray(64 * 1024)
    var total = 0
    while (total < limit) {
        val read = input.read(chunk, 0, minOf(chunk.size, limit - total))
        if (read < 0) break
        output.write(chunk, 0, read)
        total += read
    }
    return output.toByteArray()
}

/**
 * Kernel modules record the `uname -r` they were built against, and comparing
 * it with the running release is the quickest sanity check before installing.
 * ksud retries with the kernel's vermagic when they differ, so this is
 * informational. `uname -r` may carry a suffix the module lacks, so a prefix
 * match is accepted.
 */
fun kpmVermagicMatchesKernel(vermagic: String, kernelRelease: String): Boolean {
    val release = vermagic.substringBefore(' ').trim()
    if (release.isEmpty() || kernelRelease.isBlank()) return false
    return release == kernelRelease || kernelRelease.startsWith(release)
}

/**
 * Reads the AArch64 `vermagic=` entry from a relocatable ELF. Returns null for
 * anything that is not a readable 64-bit little-endian module with `.modinfo`.
 */
private fun parseKoVermagic(bytes: ByteArray): String? {
    if (bytes.size < 0x40) return null
    if (bytes[0] != 0x7f.toByte() || bytes[1] != 'E'.code.toByte() ||
        bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
    ) {
        return null
    }
    // ELFCLASS64 + ELFDATA2LSB; kpm.ko is always an AArch64 module.
    if (bytes[4].toInt() != 2 || bytes[5].toInt() != 1) return null

    fun u16(offset: Int): Int {
        if (offset < 0 || offset + 2 > bytes.size) return -1
        return (bytes[offset].toInt() and 0xff) or
            ((bytes[offset + 1].toInt() and 0xff) shl 8)
    }

    fun u32(offset: Int): Long {
        if (offset < 0 || offset + 4 > bytes.size) return -1
        return (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)
    }

    fun u64(offset: Int): Long {
        if (offset < 0 || offset + 8 > bytes.size) return -1
        var value = 0L
        for (i in 7 downTo 0) value = (value shl 8) or (bytes[offset + i].toLong() and 0xff)
        return value
    }

    val sectionTableOffset = u64(0x28)
    val sectionEntrySize = u16(0x3a)
    val sectionCount = u16(0x3c)
    val sectionNamesIndex = u16(0x3e)
    if (sectionTableOffset <= 0 || sectionEntrySize < 64 || sectionCount <= 0 ||
        sectionNamesIndex < 0 || sectionNamesIndex >= sectionCount ||
        sectionTableOffset + sectionEntrySize.toLong() * sectionCount > bytes.size
    ) {
        return null
    }

    fun sectionHeader(index: Int): Int = (sectionTableOffset + index.toLong() * sectionEntrySize).toInt()
    fun sectionOffset(index: Int): Long = u64(sectionHeader(index) + 24)
    fun sectionSize(index: Int): Long = u64(sectionHeader(index) + 32)

    val namesOffset = sectionOffset(sectionNamesIndex)
    val namesSize = sectionSize(sectionNamesIndex)
    if (namesOffset < 0 || namesSize <= 0 || namesOffset + namesSize > bytes.size) return null

    fun sectionName(nameOffset: Long): String? {
        if (nameOffset < 0 || nameOffset >= namesSize) return null
        val start = (namesOffset + nameOffset).toInt()
        var end = start
        while (end < bytes.size && bytes[end] != 0.toByte()) end++
        return String(bytes, start, end - start, Charsets.UTF_8)
    }

    for (index in 0 until sectionCount) {
        if (sectionName(u32(sectionHeader(index))) != ".modinfo") continue
        val offset = sectionOffset(index)
        val size = sectionSize(index)
        if (offset < 0 || size <= 0 || offset + size > bytes.size) return null
        var start = offset.toInt()
        val end = start + size.toInt()
        while (start < end) {
            var stop = start
            while (stop < end && bytes[stop] != 0.toByte()) stop++
            val entry = String(bytes, start, stop - start, Charsets.UTF_8)
            if (entry.startsWith("vermagic=")) {
                return entry.substringAfter('=').trim().ifEmpty { null }
            }
            start = stop + 1
        }
        return null
    }
    return null
}
