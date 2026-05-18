package com.liaofl.twofa.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [TotpAccountEntity::class],
    version = 1,
    exportSchema = true,
)
abstract class TwoFaDatabase : RoomDatabase() {
    abstract fun totpAccountDao(): TotpAccountDao

    companion object {
        @Volatile
        private var instance: TwoFaDatabase? = null

        fun getInstance(context: Context): TwoFaDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    TwoFaDatabase::class.java,
                    "twofa.db",
                ).build().also { database ->
                    instance = database
                }
            }
    }
}
