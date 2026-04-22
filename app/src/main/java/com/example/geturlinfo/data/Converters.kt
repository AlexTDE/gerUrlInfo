package com.example.geturlinfo.data

import androidx.room.TypeConverter
import java.text.SimpleDateFormat
import java.util.*

class Converters {

    private val dateFormat = SimpleDateFormat("yyyy-MM-dd", Locale.US)

    // --- для Room ---
    @TypeConverter
    fun fromTimestamp(value: Long?): Date? {
        return value?.let { Date(it) }
    }

    @TypeConverter
    fun dateToTimestamp(date: Date?): Long? {
        return date?.time
    }

    // --- для экспорта / отображения ---
    fun formatDate(date: Date?): String {
        return if (date == null) "" else dateFormat.format(date)
    }

    fun formatTimestamp(timestamp: Long?): String {
        return if (timestamp == null) "" else dateFormat.format(Date(timestamp))
    }
}
