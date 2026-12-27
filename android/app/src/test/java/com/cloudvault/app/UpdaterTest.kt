package com.cloudvault.app

import com.cloudvault.app.data.Updater
import com.cloudvault.app.data.isNewerVersion
import com.cloudvault.app.data.parseRelease
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdaterTest {
    private val sha = "ab".repeat(32)

    private fun release(url: String, name: String = "cloud-vault-android-v1.2.0.apk") = JSONObject()
        .put("tag_name", "v1.2.0")
        .put("assets", JSONArray()
            .put(JSONObject().put("name", "cloud-vault-extension-v1.2.0.zip").put("browser_download_url", Updater.DOWNLOADS + "v1.2.0/x.zip"))
            .put(JSONObject().put("name", name).put("size", 42).put("digest", "sha256:$sha").put("browser_download_url", url)))

    @Test fun comparesVersionsAsNumbers() {
        assertTrue(isNewerVersion("v1.10.0", "1.9.3"))
        assertTrue(isNewerVersion("1.0.1", "1.0"))
        assertFalse(isNewerVersion("1.0.0", "1.0.0"))
        assertFalse(isNewerVersion("1.0", "1.0.0"))
        assertFalse(isNewerVersion("0.9.9", "1.0.0"))
        assertFalse(isNewerVersion("2.0.0-beta", "1.0.0"))
        assertFalse(isNewerVersion("", "1.0.0"))
        assertFalse(isNewerVersion("99999999999.0", "1.0.0"))
    }

    @Test fun picksTheAppFile() {
        val url = Updater.DOWNLOADS + "v1.2.0/cloud-vault-android-v1.2.0.apk"
        val r = parseRelease(release(url))!!
        assertEquals("1.2.0", r.version)
        assertEquals(url, r.url)
        assertEquals(sha, r.sha256)
    }

    @Test fun refusesOtherPlacesAndUnfinishedReleases() {
        val good = Updater.DOWNLOADS + "v1.2.0/cloud-vault-android-v1.2.0.apk"
        assertNull(parseRelease(release("https://github.com/someone/else/releases/download/v1/cloud-vault-android-v1.2.0.apk")))
        assertNull(parseRelease(release(good, name = "other.apk")))
        assertNull(parseRelease(release(good).put("prerelease", true)))
        assertNull(parseRelease(JSONObject()))
    }
}
