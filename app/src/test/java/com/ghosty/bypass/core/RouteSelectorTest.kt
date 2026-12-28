package com.ghosty.bypass.core

import org.junit.Assert.*
import org.junit.Test

class RouteSelectorTest {

    @Test
    fun ruGoesDirect() {
        assertFalse(RouteSelector.shouldProxy("yandex.ru"))
        assertFalse(RouteSelector.shouldProxy("gosuslugi.gov.ru"))
    }

    @Test
    fun foreignGoesProxy() {
        assertTrue(RouteSelector.shouldProxy("youtube.com"))
        assertTrue(RouteSelector.shouldProxy("github.com"))
    }
}
