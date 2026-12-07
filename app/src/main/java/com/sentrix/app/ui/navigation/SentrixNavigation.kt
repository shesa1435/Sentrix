package com.sentrix.app.ui.navigation

import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ScaffoldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.navigation
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.sentrix.app.R
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.ui.components.BottomNavItem
import com.sentrix.app.ui.components.BottomNavigationBar
import com.sentrix.app.ui.screens.history.HistoryScreen
import com.sentrix.app.ui.screens.history.ScanDetailScreen
import com.sentrix.app.ui.screens.home.HomeScreen
import com.sentrix.app.ui.screens.scanner.ScanResultScreen
import com.sentrix.app.ui.screens.scanner.ScannerScreen
import com.sentrix.app.ui.screens.settings.SettingsScreen
import com.sentrix.app.ui.viewmodel.ScanViewModel

object SentrixRoutes {
    const val HOME = "home"
    const val HISTORY = "history"
    const val SETTINGS = "settings"

    const val SCAN_FLOW = "scan_flow"
    const val ARG_TARGET_TYPE = "targetType"
    const val SCANNER = "scanner/{$ARG_TARGET_TYPE}"
    const val RESULTS = "results"

    const val ARG_SCAN_ID = "scanId"
    const val SCAN_DETAIL = "scan_detail/{$ARG_SCAN_ID}"

    fun scanner(targetType: ScanTargetType = ScanTargetType.URL): String =
        "scanner/${targetType.name}"

    fun scanDetail(scanId: Long): String = "scan_detail/$scanId"
}

enum class SentrixDestination(
    val route: String,
    val label: String,
    @param:DrawableRes val iconRes: Int
) {
    HOME(
        route = SentrixRoutes.HOME,
        label = "Home",
        iconRes = R.drawable.ic_nav_home
    ),
    HISTORY(
        route = SentrixRoutes.HISTORY,
        label = "History",
        iconRes = R.drawable.ic_nav_history
    ),
    SETTINGS(
        route = SentrixRoutes.SETTINGS,
        label = "Settings",
        iconRes = R.drawable.ic_nav_settings
    )
}

@Composable
fun SentrixApp(
    modifier: Modifier = Modifier,
    navController: NavHostController = rememberNavController()
) {
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = navBackStackEntry?.destination

    val bottomNavItems = remember {
        SentrixDestination.entries.map { destination ->
            BottomNavItem(
                route = destination.route,
                label = destination.label,
                iconRes = destination.iconRes
            )
        }
    }

    val currentTabRoute = SentrixDestination.entries.firstOrNull { destination ->
        currentDestination?.hierarchy?.any { it.route == destination.route } == true
    }?.route

    fun navigateToTab(route: String) {
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = if (currentTabRoute != null) {
            ScaffoldDefaults.contentWindowInsets
        } else {
            WindowInsets(0, 0, 0, 0)
        },
        bottomBar = {
            if (currentTabRoute != null) {
                BottomNavigationBar(
                    items = bottomNavItems,
                    currentRoute = currentTabRoute,
                    onNavigate = { item -> navigateToTab(item.route) }
                )
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = SentrixDestination.HOME.route,
            modifier = Modifier.fillMaxSize()
        ) {
            composable(SentrixDestination.HOME.route) {
                HomeScreen(
                    contentPadding = innerPadding,
                    onScanUrl = {
                        navController.navigate(SentrixRoutes.scanner(ScanTargetType.URL))
                    },
                    onScanMessage = {
                        navController.navigate(SentrixRoutes.scanner(ScanTargetType.MESSAGE))
                    },
                    onOpenHistory = { navigateToTab(SentrixDestination.HISTORY.route) },
                    onOpenScanDetail = { scanId ->
                        navController.navigate(SentrixRoutes.scanDetail(scanId))
                    }
                )
            }

            navigation(
                startDestination = SentrixRoutes.SCANNER,
                route = SentrixRoutes.SCAN_FLOW
            ) {
                composable(
                    route = SentrixRoutes.SCANNER,
                    arguments = listOf(
                        navArgument(SentrixRoutes.ARG_TARGET_TYPE) {
                            type = NavType.StringType
                            defaultValue = ScanTargetType.URL.name
                        }
                    )
                ) { backStackEntry ->
                    val parentEntry = remember(backStackEntry) {
                        navController.getBackStackEntry(SentrixRoutes.SCAN_FLOW)
                    }
                    val scanViewModel: ScanViewModel = hiltViewModel(parentEntry)
                    val targetArg = backStackEntry.arguments
                        ?.getString(SentrixRoutes.ARG_TARGET_TYPE)
                    val initialTarget = runCatching {
                        ScanTargetType.valueOf(targetArg ?: ScanTargetType.URL.name)
                    }.getOrDefault(ScanTargetType.URL)

                    ScannerScreen(
                        initialTargetType = initialTarget,
                        viewModel = scanViewModel,
                        onNavigateBack = { navController.popBackStack() },
                        onNavigateToResult = {
                            navController.navigate(SentrixRoutes.RESULTS) {
                                launchSingleTop = true
                            }
                        }
                    )
                }

                composable(SentrixRoutes.RESULTS) { backStackEntry ->
                    val parentEntry = remember(backStackEntry) {
                        navController.getBackStackEntry(SentrixRoutes.SCAN_FLOW)
                    }
                    val scanViewModel: ScanViewModel = hiltViewModel(parentEntry)

                    ScanResultScreen(
                        viewModel = scanViewModel,
                        onNavigateBack = { navController.popBackStack() },
                        onScanAnother = { navController.popBackStack() },
                        onOpenSavedScan = { scanId ->
                            navController.navigate(SentrixRoutes.scanDetail(scanId))
                        }
                    )
                }
            }

            composable(SentrixDestination.HISTORY.route) {
                HistoryScreen(
                    contentPadding = innerPadding,
                    onOpenScanDetail = { scanId ->
                        navController.navigate(SentrixRoutes.scanDetail(scanId))
                    }
                )
            }

            composable(
                route = SentrixRoutes.SCAN_DETAIL,
                arguments = listOf(
                    navArgument(SentrixRoutes.ARG_SCAN_ID) {
                        type = NavType.LongType
                    }
                )
            ) { backStackEntry ->
                val scanId = backStackEntry.arguments?.getLong(SentrixRoutes.ARG_SCAN_ID) ?: -1L
                ScanDetailScreen(
                    scanId = scanId,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(SentrixDestination.SETTINGS.route) {
                SettingsScreen(contentPadding = innerPadding)
            }
        }
    }
}
