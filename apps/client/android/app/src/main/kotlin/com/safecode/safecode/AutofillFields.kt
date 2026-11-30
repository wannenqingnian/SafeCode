package com.safecode.safecode

internal enum class AutofillRole { USERNAME, PASSWORD, TEXT, EXCLUDED }

internal data class AutofillField<T>(
    val id: T,
    val role: AutofillRole,
    val focused: Boolean = false,
    val currentPassword: Boolean = false,
)

internal data class AutofillTargets<T>(val username: T? = null, val password: T? = null)

internal fun <T> AutofillTargets<T>.matchesForm(fields: List<AutofillField<T>>): Boolean {
    if (username == null && password == null) return false
    return (username == null || fields.count {
        it.id == username && (it.role == AutofillRole.USERNAME || it.role == AutofillRole.TEXT)
    } == 1) && (password == null || fields.count {
        it.id == password && it.role == AutofillRole.PASSWORD
    } == 1)
}

internal fun <T> selectAutofillTargets(
    fields: List<AutofillField<T>>,
    containerFocused: Boolean = false,
): AutofillTargets<T>? {
    if (fields.isEmpty()) return null
    val focused = fields.withIndex().filter { it.value.focused }
    if (focused.size > 1) return null

    fun forPassword(index: Int): AutofillTargets<T> {
        val preceding = fields.subList(0, index).takeLastWhile {
            it.role != AutofillRole.PASSWORD && it.role != AutofillRole.EXCLUDED
        }
        val explicit = preceding.lastOrNull { it.role == AutofillRole.USERNAME }
        val username = explicit ?: preceding.singleOrNull { it.role == AutofillRole.TEXT }
        return AutofillTargets(username?.id, fields[index].id)
    }

    if (focused.isEmpty()) {
        if (!containerFocused) return null
        val password = fields.withIndex().filter { it.value.role == AutofillRole.PASSWORD }
        val preferred = password.singleOrNull { it.value.currentPassword } ?: password.singleOrNull()
        if (preferred != null) return forPassword(preferred.index)
        return if (password.isEmpty()) {
            fields.singleOrNull { it.role == AutofillRole.USERNAME }?.let {
                AutofillTargets(username = it.id)
            }
        } else null
    }

    val (index, field) = focused.single()
    return when (field.role) {
        AutofillRole.EXCLUDED -> null
        AutofillRole.PASSWORD -> forPassword(index)
        AutofillRole.USERNAME, AutofillRole.TEXT -> {
            val password = fields.drop(index + 1).takeWhile {
                it.role != AutofillRole.USERNAME && it.role != AutofillRole.EXCLUDED
            }.firstOrNull { it.role == AutofillRole.PASSWORD }
            val paired = password?.let { forPassword(fields.indexOf(it)) }
            if (paired?.username == field.id) paired
            else if (field.role == AutofillRole.USERNAME) AutofillTargets(username = field.id)
            else null
        }
    }
}

internal fun exactHttpsAutofillAuthority(
    authority: String?,
    scheme: String?,
    browserTrusted: Boolean,
): String? = authority?.takeIf { browserTrusted && scheme == "https" }
