package com.safecode.safecode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillFieldsTest {
    @Test
    fun originalFieldsRemainValidWhenFocusMovesButCannotBeReplacedByAnotherForm() {
        val target = AutofillTargets("account", "password")
        val account = AutofillField("account", AutofillRole.TEXT)
        val password = AutofillField("password", AutofillRole.PASSWORD)
        val submit = AutofillField("submit", AutofillRole.EXCLUDED, focused = true)
        assertTrue(target.matchesForm(listOf(account, password, submit)))
        assertFalse(target.matchesForm(listOf(account, password.copy(id = "another-password"), submit)))
        assertFalse(target.matchesForm(listOf(account, password.copy(role = AutofillRole.EXCLUDED), submit)))
        assertFalse(target.matchesForm(listOf(account, password, password)))
    }

    @Test
    fun reloadsSelectTheCurrentDocumentFieldsWithOrWithoutVirtualFocus() {
        for (load in 1..3) {
            val username = "username-$load"
            val password = "password-$load"
            val form = listOf(
                AutofillField(username, AutofillRole.USERNAME),
                AutofillField(password, AutofillRole.PASSWORD, focused = load != 2),
            )
            assertEquals(
                AutofillTargets(username, password),
                selectAutofillTargets(form, containerFocused = true),
            )
        }
    }

    @Test
    fun usesOnlyTheAccountBelongingToTheFocusedPassword() {
        val form = listOf(
            AutofillField("other-account", AutofillRole.USERNAME),
            AutofillField("other-password", AutofillRole.PASSWORD),
            AutofillField("account", AutofillRole.TEXT),
            AutofillField("password", AutofillRole.PASSWORD, focused = true),
        )
        assertEquals(AutofillTargets("account", "password"), selectAutofillTargets(form))
        assertNull(selectAutofillTargets(form.map { it.copy(focused = false) }, true))
    }

    @Test
    fun fillsOnlyTheRequestedStepAndAvoidsUnrelatedFields() {
        val username = AutofillField("email", AutofillRole.USERNAME, focused = true)
        val password = AutofillField("password", AutofillRole.PASSWORD, focused = true)
        assertEquals(AutofillTargets(username = "email"), selectAutofillTargets(listOf(username)))
        assertEquals(AutofillTargets(password = "password"), selectAutofillTargets(listOf(password)))
        assertNull(selectAutofillTargets(listOf(
            AutofillField("otp", AutofillRole.EXCLUDED, focused = true),
            password.copy(focused = false),
        )))
        assertNull(selectAutofillTargets(listOf(
            AutofillField("unknown", AutofillRole.TEXT, focused = true),
            AutofillField("other", AutofillRole.TEXT),
            password.copy(focused = false),
        )))
    }

    @Test
    fun websiteRequiresTrustedBrowserAndAnExplicitHttpsScheme() {
        assertEquals("example.test:8443", exactHttpsAutofillAuthority("example.test:8443", "https", true))
        assertNull(exactHttpsAutofillAuthority("example.test", null, true))
        assertNull(exactHttpsAutofillAuthority("example.test", "http", true))
        assertNull(exactHttpsAutofillAuthority("example.test", "https", false))
    }
}
