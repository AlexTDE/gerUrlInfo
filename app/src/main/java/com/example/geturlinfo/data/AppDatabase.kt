package com.example.geturlinfo.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import com.example.geturlinfo.data.UrlFeatureDao
import com.example.geturlinfo.data.UrlFeatureEntity

@Database(entities = [UrlFeatureEntity::class], version = 3, exportSchema = true)
@TypeConverters(Converters::class)
abstract class AppDatabase : RoomDatabase() {
    abstract fun urlFeatureDao(): UrlFeatureDao

    companion object {
        @Volatile private var INSTANCE: AppDatabase? = null

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "phish_db"
                )
                    .fallbackToDestructiveMigration() // ← добавь эту строку
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
