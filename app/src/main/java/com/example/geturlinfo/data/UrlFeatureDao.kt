package com.example.geturlinfo.data

import androidx.room.*

@Dao
interface UrlFeatureDao {

    /** Добавление или обновление записи */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(entity: UrlFeatureEntity)

    /** Получение всех данных */
    @Query("SELECT * FROM url_features")
    suspend fun getAll(): List<UrlFeatureEntity>

    /** Подсчёт успешных (где есть HTTP-код ответа) */
    @Query("SELECT COUNT(*) FROM url_features WHERE statusCode IS NOT NULL")
    suspend fun countSuccessful(): Int

    /** Подсчёт неуспешных (где нет HTTP-кода ответа) */
    @Query("SELECT COUNT(*) FROM url_features WHERE statusCode IS NULL")
    suspend fun countFailed(): Int

    /** Обновление Android-специфичных флагов */
    @Query("""
        UPDATE url_features 
        SET overlayAttempt = :overlay, 
            notificationInjection = :notif, 
            webviewMisuse = :webview, 
            instantAppFlag = :instant
        WHERE url = :url
    """)
    suspend fun updateAndroidFlags(
        url: String,
        overlay: Boolean?,
        notif: Boolean?,
        webview: String?,
        instant: Boolean?
    )

    /** Очистка таблицы (если нужно перезапустить сбор) */
    @Query("DELETE FROM url_features")
    suspend fun clearAll()
}
