DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="pl" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>admin.gadnet - Dashboard</title>
    
    <!-- Official GADNET Design System & Fonts -->
    <link rel="stylesheet" href="/static/css/design-system.css">
    <link rel="stylesheet" href="/static/css/admin-header.css">
    <link rel="stylesheet" href="/static/css/admin-pages.css">
    <link rel="stylesheet" href="/static/css/dashboard-home.css">
    <link rel="stylesheet" href="/static/css/security-news.css">

    <style>
        :root {
            --bg-page: #080d1a;
            --bg-card: #14243a;
            --border-card: #34536b;
            --border-hover: #487294;
            --accent-cyan: #38bdf8;
            --accent-emerald: #10b981;
            --accent-teal: #77e0d4;
            --text-main: #e2edf8;
            --text-muted: #b3c5d7;
            --text-dim: #64748b;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            -webkit-tap-highlight-color: transparent;
        }

        body {
            font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
            background: radial-gradient(circle at top right, #0f1d33 0%, #080d1a 60%, #050811 100%);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            position: relative;
            overflow-x: hidden;
        }

        /* Sidebar GADNET Navigation (Desktop default, slide-out on Mobile) */
        .sidebar {
            width: 240px;
            background: rgba(10, 18, 32, 0.98);
            border-right: 1px solid var(--border-card);
            padding: 20px 14px;
            display: flex;
            flex-direction: column;
            gap: 24px;
            flex-shrink: 0;
            z-index: 50;
            transition: transform 0.3s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .sidebar-brand {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 0 8px;
            text-decoration: none;
            color: #fff;
        }
        .sidebar-logo {
            width: 36px;
            height: 36px;
            border-radius: 8px;
            background: linear-gradient(135deg, #0ea5e9, #059669);
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 800;
            font-size: 18px;
            color: white;
            box-shadow: 0 0 15px rgba(14, 165, 233, 0.4);
        }
        .sidebar-title {
            font-size: 15px;
            font-weight: 700;
            letter-spacing: 0.5px;
        }
        .sidebar-subtitle {
            font-size: 11px;
            color: var(--accent-cyan);
            font-family: monospace;
        }
        .sidebar-nav {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }
        .sidebar-section-title {
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: var(--text-dim);
            padding: 8px 12px 4px;
        }
        .sidebar-link {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 9px 12px;
            border-radius: 8px;
            color: var(--text-muted);
            text-decoration: none;
            font-size: 13px;
            font-weight: 500;
            transition: all 0.15s ease;
        }
        .sidebar-link:hover {
            color: #fff;
            background: rgba(56, 189, 248, 0.08);
        }
        .sidebar-link.active {
            color: #fff;
            background: rgba(56, 189, 248, 0.16);
            border-left: 3px solid var(--accent-cyan);
        }

        /* Mobile Sidebar Backdrop Overlay */
        .sidebar-overlay {
            position: fixed;
            inset: 0;
            background: rgba(0, 0, 0, 0.65);
            backdrop-filter: blur(4px);
            z-index: 45;
            display: none;
            opacity: 0;
            transition: opacity 0.25s ease;
        }
        .sidebar-overlay.active {
            display: block;
            opacity: 1;
        }

        /* Main Content Container */
        .main-wrapper {
            flex: 1;
            display: flex;
            flex-direction: column;
            min-width: 0;
            overflow-y: auto;
        }

        /* Top Bar */
        .top-navbar {
            height: 52px;
            border-bottom: 1px solid rgba(52, 83, 107, 0.5);
            background: rgba(10, 18, 32, 0.6);
            backdrop-filter: blur(10px);
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 24px;
            gap: 12px;
        }
        .top-navbar-left {
            display: flex;
            align-items: center;
            gap: 12px;
            min-width: 0;
        }
        .mobile-hamburger-btn {
            display: none;
            background: rgba(15, 28, 48, 0.8);
            border: 1px solid var(--border-card);
            border-radius: 8px;
            width: 36px;
            height: 36px;
            align-items: center;
            justify-content: center;
            color: #e2edf8;
            cursor: pointer;
            flex-shrink: 0;
        }
        .mobile-hamburger-btn:hover {
            border-color: var(--accent-cyan);
            color: #fff;
        }
        .breadcrumb-trail {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 12px;
            color: var(--text-muted);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .breadcrumb-trail strong {
            color: #fff;
        }
        .top-status-pills {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 12px;
            flex-shrink: 0;
        }
        .voice-mode-badge {
            display: flex;
            align-items: center;
            gap: 6px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.35);
            color: #6ee7b7;
            padding: 3px 10px;
            border-radius: 9999px;
            font-size: 11px;
            font-family: monospace;
            font-weight: 600;
            white-space: nowrap;
        }
        .voice-mode-badge .dot {
            width: 6px;
            height: 6px;
            background: #10b981;
            border-radius: 50%;
            box-shadow: 0 0 6px #10b981;
        }

        /* Dashboard Canvas */
        .dashboard-canvas {
            padding: 24px 28px 48px;
            max-width: 1560px;
            width: 100%;
            margin: 0 auto;
        }

        /* The Exact Overview Card from Screenshot */
        .overview-card {
            background: var(--bg-card);
            border: 1px solid var(--border-card);
            border-radius: 14px;
            padding: 18px 20px 20px;
            margin-bottom: 16px;
            box-shadow: 0 8px 30px rgba(0, 0, 0, 0.35);
        }

        /* Overview Header with Voice Command Bar in Middle (RED CIRCLED AREA) */
        .overview-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            margin-bottom: 16px;
            position: relative;
        }

        .overview-title-wrap {
            display: flex;
            align-items: center;
            gap: 12px;
            flex-shrink: 0;
        }

        .overview-title {
            font-size: 20px;
            font-weight: 600;
            color: #fff;
            letter-spacing: -0.2px;
            white-space: nowrap;
            margin: 0;
        }

        /* ============================================================ */
        /* VOICE COMMAND BAR (Exact location marked in red by user)    */
        /* ============================================================ */
        .voice-command-bar {
            display: flex;
            align-items: center;
            background: rgba(13, 23, 40, 0.85);
            border: 1px solid rgba(56, 189, 248, 0.28);
            border-radius: 9999px;
            padding: 4px 6px 4px 14px;
            gap: 10px;
            flex: 1;
            max-width: 720px;
            margin: 0;
            transition: all 0.2s ease;
            box-shadow: 0 2px 10px rgba(0, 0, 0, 0.2);
            position: relative;
            min-width: 220px;
        }
        .voice-command-bar:focus-within {
            border-color: var(--accent-cyan);
            background: rgba(15, 27, 46, 0.95);
            box-shadow: 0 0 16px rgba(56, 189, 248, 0.25), 0 2px 10px rgba(0, 0, 0, 0.3);
        }

        .voice-search-icon {
            color: #64748b;
            flex-shrink: 0;
        }

        .voice-command-input {
            flex: 1;
            background: transparent;
            border: none;
            outline: none;
            color: #f1f5f9;
            font-size: 13.5px;
            font-family: inherit;
            min-width: 0;
        }
        .voice-command-input::placeholder {
            color: #64748b;
            font-size: 13px;
        }

        .voice-kbd-shortcut {
            font-family: monospace;
            font-size: 11px;
            background: rgba(51, 65, 85, 0.5);
            border: 1px solid rgba(100, 116, 139, 0.3);
            border-radius: 4px;
            padding: 2px 6px;
            color: #94a3b8;
            user-select: none;
            flex-shrink: 0;
        }

        .voice-bar-buttons {
            display: flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
        }

        /* Microphone Button */
        .mic-btn {
            background: linear-gradient(135deg, #0284c7, #0369a1);
            color: #fff;
            border: none;
            width: 34px;
            height: 34px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: all 0.2s ease;
            position: relative;
            box-shadow: 0 0 10px rgba(2, 132, 199, 0.3);
            touch-action: manipulation;
        }
        .mic-btn:hover {
            background: linear-gradient(135deg, #0ea5e9, #0284c7);
            transform: scale(1.06);
            box-shadow: 0 0 15px rgba(14, 165, 233, 0.5);
        }
        .mic-btn.listening {
            background: linear-gradient(135deg, #ef4444, #dc2626);
            box-shadow: 0 0 18px rgba(239, 68, 68, 0.6);
            animation: pulse-ring 1.5s infinite;
        }

        @keyframes pulse-ring {
            0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.7); }
            70% { box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }
            100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }

        /* Temporary Test Commands Menu Button */
        .quick-menu-wrap {
            position: relative;
        }
        .menu-btn {
            background: rgba(30, 41, 59, 0.8);
            border: 1px solid rgba(71, 85, 105, 0.4);
            color: #cbd5e1;
            width: 34px;
            height: 34px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: all 0.15s ease;
            touch-action: manipulation;
        }
        .menu-btn:hover {
            background: rgba(51, 65, 85, 0.9);
            color: #fff;
            border-color: var(--accent-cyan);
        }

        /* Dropdown with test commands */
        .quick-dropdown {
            position: absolute;
            top: calc(100% + 10px);
            right: 0;
            width: 350px;
            max-width: calc(100vw - 32px);
            background: #0f1c2e;
            border: 1px solid var(--border-card);
            border-radius: 12px;
            box-shadow: 0 16px 36px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(56, 189, 248, 0.15);
            z-index: 100;
            overflow: hidden;
            display: none;
        }
        .quick-dropdown.active {
            display: block;
            animation: dropdown-appear 0.15s ease;
        }
        @keyframes dropdown-appear {
            from { opacity: 0; transform: translateY(-6px); }
            to { opacity: 1; transform: translateY(0); }
        }

        .dropdown-tabs {
            display: flex;
            background: rgba(11, 20, 36, 0.95);
            border-bottom: 1px solid rgba(52, 83, 107, 0.5);
        }
        .dropdown-tab-btn {
            flex: 1;
            background: none;
            border: none;
            padding: 9px 10px;
            font-size: 11px;
            font-weight: 600;
            color: #94a3b8;
            cursor: pointer;
            text-align: center;
            transition: all 0.15s ease;
            border-bottom: 2px solid transparent;
        }
        .dropdown-tab-btn:hover {
            color: #fff;
        }
        .dropdown-tab-btn.active {
            color: var(--accent-cyan);
            border-bottom-color: var(--accent-cyan);
            background: rgba(56, 189, 248, 0.08);
        }
        .clear-history-btn {
            background: rgba(239, 68, 68, 0.12);
            border: 1px solid rgba(239, 68, 68, 0.3);
            color: #fca5a5;
            font-size: 11px;
            font-weight: 500;
            padding: 3px 8px;
            border-radius: 5px;
            cursor: pointer;
            transition: all 0.15s ease;
            display: inline-flex;
            align-items: center;
            gap: 5px;
        }
        .clear-history-btn:hover {
            background: rgba(239, 68, 68, 0.25);
            color: #fff;
            border-color: rgba(239, 68, 68, 0.5);
        }
        .clear-history-btn svg {
            flex-shrink: 0;
        }

        .dropdown-header {
            padding: 8px 12px;
            background: rgba(16, 28, 48, 0.9);
            border-bottom: 1px solid rgba(52, 83, 107, 0.4);
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 10.5px;
            color: var(--text-muted);
            font-weight: 600;
        }
        .dropdown-badge {
            background: rgba(56, 189, 248, 0.15);
            color: var(--accent-cyan);
            border: 1px solid rgba(56, 189, 248, 0.3);
            border-radius: 4px;
            padding: 1px 6px;
            font-family: monospace;
            font-size: 10px;
        }
        .dropdown-list {
            list-style: none;
            padding: 6px;
            max-height: 280px;
            overflow-y: auto;
        }
        .dropdown-list li {
            padding: 10px;
            border-radius: 8px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 10px;
            transition: background 0.15s ease;
        }
        .dropdown-list li:hover, .dropdown-list li:active {
            background: rgba(56, 189, 248, 0.12);
        }
        .cmd-icon-box {
            width: 30px;
            height: 30px;
            border-radius: 7px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            background: rgba(22, 34, 52, 0.7);
            border: 1px solid rgba(71, 85, 105, 0.4);
            color: #94a3b8;
            transition: all 0.15s ease;
        }
        .dropdown-list li:hover .cmd-icon-box {
            border-color: var(--accent-cyan);
            color: var(--accent-cyan);
            background: rgba(56, 189, 248, 0.12);
        }
        .cmd-icon-box.success {
            color: var(--accent-cyan);
            border-color: rgba(56, 189, 248, 0.35);
            background: rgba(56, 189, 248, 0.08);
        }
        .cmd-icon-box.warning {
            color: #f59e0b;
            border-color: rgba(245, 158, 11, 0.35);
            background: rgba(245, 158, 11, 0.08);
        }
        .cmd-icon-box svg {
            display: block;
        }
        .dropdown-list li .cmd-icon {
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .dropdown-list li .cmd-info strong {
            display: block;
            font-size: 12.5px;
            color: #f1f5f9;
        }
        .dropdown-list li .cmd-info small {
            display: block;
            font-size: 11px;
            color: #94a3b8;
        }
        .dropdown-pane {
            display: block;
        }
        .empty-history {
            padding: 24px 16px;
            text-align: center;
            color: #64748b;
            font-size: 12px;
            line-height: 1.5;
        }
        .dropdown-security-note {
            padding: 10px 14px;
            background: rgba(8, 15, 27, 0.95);
            border-top: 1px solid rgba(52, 83, 107, 0.45);
            display: flex;
            align-items: flex-start;
            gap: 10px;
            font-size: 11px;
            color: #94a3b8;
            line-height: 1.4;
        }
        .dropdown-security-note .note-icon {
            color: var(--accent-cyan);
            flex-shrink: 0;
            margin-top: 2px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .dropdown-security-note .note-content {
            flex: 1;
        }
        .dropdown-security-note strong {
            display: block;
            color: #e2e8f0;
            font-size: 11px;
            font-weight: 600;
            margin-bottom: 2px;
            letter-spacing: 0.2px;
        }
        .dropdown-security-note span {
            display: block;
            color: #94a3b8;
            font-size: 10.5px;
        }
        .cmd-meta {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 10px;
            color: #64748b;
            margin-top: 2px;
        }
        .cmd-status-dot {
            display: inline-block;
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: #10b981;
        }
        .cmd-status-dot.error {
            background: #ef4444;
        }

        /* Right actions in Overview Header */
        .overview-header-actions {
            display: flex;
            align-items: center;
            gap: 10px;
            flex-shrink: 0;
        }

        .hero-live {
            display: flex;
            align-items: center;
            gap: 6px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.25);
            padding: 5px 12px;
            border-radius: 8px;
            font-size: 12px;
            color: #6ee7b7;
            font-weight: 500;
            white-space: nowrap;
        }
        .hero-live-dot {
            width: 7px;
            height: 7px;
            background: #10b981;
            border-radius: 50%;
            box-shadow: 0 0 6px #10b981;
        }

        .period-select {
            background: #0f1d33;
            border: 1px solid var(--border-card);
            color: var(--text-main);
            padding: 6px 12px;
            border-radius: 8px;
            font-size: 12px;
            cursor: pointer;
            outline: none;
            white-space: nowrap;
        }
        .period-select:focus {
            border-color: var(--accent-cyan);
        }

        /* ============================================================ */
        /* THE EXACT CARD FROM THE SCREENSHOT (Verdict + Security News) */
        /* ============================================================ */
        .overview-verdict {
            display: grid;
            grid-template-columns: 280px 1px 1fr;
            background: #102c39;
            border: 1px solid #366d70;
            border-radius: 12px;
            padding: 16px 20px;
            gap: 20px;
            align-items: center;
        }

        /* Left side: Network Safety */
        .overview-verdict-main {
            display: flex;
            align-items: center;
            gap: 14px;
        }
        .verdict-shield-wrap {
            position: relative;
            flex-shrink: 0;
        }
        .verdict-shield-icon {
            width: 42px;
            height: 42px;
            display: block;
        }
        .verdict-status-dot {
            width: 10px;
            height: 10px;
            background: #10b981;
            border: 2px solid #102c39;
            border-radius: 50%;
            position: absolute;
            bottom: -2px;
            right: -2px;
            box-shadow: 0 0 8px #10b981;
        }

        .overview-kicker {
            font-size: 10.5px;
            text-transform: uppercase;
            font-weight: 700;
            letter-spacing: 0.8px;
            color: #8ae5d9;
            margin-bottom: 2px;
        }
        .overview-headline {
            font-size: 19px;
            font-weight: 700;
            color: #fff;
            line-height: 1.2;
            margin-bottom: 2px;
        }
        .overview-detail {
            font-size: 12px;
            color: #b3c5d7;
        }

        /* Vertical Divider */
        .verdict-divider {
            width: 1px;
            height: 70%;
            background: rgba(54, 109, 112, 0.6);
        }

        /* Right side: Security around the world */
        .security-news-card {
            display: flex;
            flex-direction: column;
            gap: 6px;
            min-width: 0;
        }
        .news-header-line {
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .news-title-link {
            color: #f1f5f9;
            font-size: 13.5px;
            font-weight: 600;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            gap: 4px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 85%;
        }
        .news-title-link:hover {
            color: var(--accent-cyan);
            text-decoration: underline;
        }
        .news-nav-controls {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 11px;
            color: var(--text-muted);
            background: rgba(14, 38, 50, 0.7);
            border: 1px solid rgba(54, 109, 112, 0.7);
            border-radius: 6px;
            padding: 2px 8px;
        }
        .news-nav-btn {
            background: none;
            border: none;
            color: #94a3b8;
            cursor: pointer;
            font-size: 13px;
            padding: 0 4px;
        }
        .news-nav-btn:hover {
            color: #fff;
        }

        .news-meta-row {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 11.5px;
            color: #94a3b8;
            flex-wrap: wrap;
        }
        .news-badge {
            background: #0f3747;
            border: 1px solid #165b75;
            color: #5eead4;
            padding: 1px 6px;
            border-radius: 4px;
            font-size: 10.5px;
            font-weight: 600;
        }
        .news-unread-label {
            margin-left: auto;
            color: #64748b;
            font-size: 11px;
        }

        .news-bottom-line {
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 11px;
            color: #64748b;
            margin-top: 2px;
            gap: 8px;
            flex-wrap: wrap;
        }
        .news-action-icons {
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .news-icon-btn {
            background: rgba(14, 38, 50, 0.8);
            border: 1px solid rgba(54, 109, 112, 0.6);
            border-radius: 6px;
            width: 26px;
            height: 26px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #94a3b8;
            cursor: pointer;
            transition: all 0.15s ease;
        }
        .news-icon-btn:hover {
            color: #fff;
            border-color: #77e0d4;
        }

        /* Bottom stats row */
        .overview-stats-row {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 12px;
            margin-top: 14px;
        }
        .overview-chip {
            background: rgba(16, 32, 52, 0.7);
            border: 1px solid var(--border-card);
            border-radius: 10px;
            padding: 12px 14px;
        }
        .overview-chip .kicker {
            font-size: 10.5px;
            text-transform: uppercase;
            font-weight: 700;
            color: var(--accent-cyan);
            margin-bottom: 4px;
        }
        .overview-chip .value {
            font-size: 18px;
            font-weight: 700;
            color: #fff;
            font-variant-numeric: tabular-nums;
        }
        .overview-chip .note {
            font-size: 11.5px;
            color: var(--text-muted);
            margin-top: 2px;
        }

        /* Voice Feedback Toast Notification */
        .voice-feedback-toast {
            position: fixed;
            bottom: 24px;
            right: 28px;
            background: rgba(15, 28, 48, 0.95);
            border: 1px solid var(--accent-cyan);
            border-radius: 12px;
            padding: 14px 18px;
            display: flex;
            align-items: center;
            gap: 14px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.6), 0 0 20px rgba(56, 189, 248, 0.2);
            z-index: 999;
            max-width: 480px;
            width: calc(100% - 32px);
            transform: translateY(120px);
            opacity: 0;
            pointer-events: none;
            transition: all 0.3s cubic-bezier(0.16, 1, 0.3, 1);
        }
        .voice-feedback-toast.show {
            transform: translateY(0);
            opacity: 1;
            pointer-events: auto;
        }
        .toast-icon {
            width: 38px;
            height: 38px;
            border-radius: 50%;
            background: rgba(16, 185, 129, 0.15);
            border: 1px solid rgba(16, 185, 129, 0.4);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #10b981;
            font-size: 18px;
            flex-shrink: 0;
        }
        .toast-content {
            flex: 1;
            min-width: 0;
        }
        .toast-title {
            font-size: 12.5px;
            font-weight: 700;
            color: #fff;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .toast-badge {
            font-size: 10px;
            padding: 1px 6px;
            border-radius: 4px;
            background: rgba(56, 189, 248, 0.2);
            color: var(--accent-cyan);
            font-family: monospace;
        }
        .toast-text {
            font-size: 12px;
            color: #cbd5e1;
            margin-top: 2px;
        }

        /* ============================================================ */
        /* TECHNICAL GADNET VOICE RECOGNITION POPUP MODAL               */
        /* ============================================================ */
        .voice-modal-backdrop {
            position: fixed;
            inset: 0;
            background: rgba(5, 10, 20, 0.85);
            backdrop-filter: blur(10px);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 1000;
            opacity: 0;
            pointer-events: none;
            padding: 16px;
            transition: opacity 0.2s ease;
        }
        .voice-modal-backdrop.active {
            opacity: 1;
            pointer-events: auto;
        }

        .voice-tech-modal {
            background: linear-gradient(145deg, #0e1b2e 0%, #08111e 100%);
            border: 1px solid rgba(56, 189, 248, 0.4);
            border-radius: 18px;
            width: 100%;
            max-width: 580px;
            padding: 24px;
            box-shadow: 0 0 50px rgba(6, 182, 212, 0.25), 0 25px 60px rgba(0, 0, 0, 0.85);
            position: relative;
            transform: scale(0.95);
            transition: transform 0.2s cubic-bezier(0.16, 1, 0.3, 1);
            max-height: 94vh;
            overflow-y: auto;
        }
        .voice-modal-backdrop.active .voice-tech-modal {
            transform: scale(1);
        }

        .modal-header-tech {
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid rgba(52, 83, 107, 0.4);
            padding-bottom: 12px;
            margin-bottom: 16px;
        }
        .modal-tech-tag {
            font-family: monospace;
            font-size: 11px;
            color: var(--accent-cyan);
            display: flex;
            align-items: center;
            gap: 8px;
            letter-spacing: 0.5px;
        }
        .modal-tech-tag .tag-dot {
            width: 7px;
            height: 7px;
            background: #10b981;
            border-radius: 50%;
            box-shadow: 0 0 8px #10b981;
        }
        .modal-close-btn {
            background: none;
            border: none;
            color: #94a3b8;
            font-size: 24px;
            cursor: pointer;
            padding: 4px 8px;
            line-height: 1;
        }
        .modal-close-btn:hover {
            color: #fff;
        }

        /* Pulsing Mic Centerpiece */
        .modal-mic-center {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            margin: 6px 0 16px;
        }
        .modal-pulse-orb {
            width: 80px;
            height: 80px;
            border-radius: 50%;
            background: radial-gradient(circle, #0284c7 0%, #0369a1 60%, #082f49 100%);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            position: relative;
            cursor: pointer;
            box-shadow: 0 0 25px rgba(14, 165, 233, 0.5);
            transition: transform 0.2s ease;
            touch-action: manipulation;
        }
        .modal-pulse-orb:hover, .modal-pulse-orb:active {
            transform: scale(1.05);
        }
        .modal-pulse-orb.recording {
            background: radial-gradient(circle, #ef4444 0%, #b91c1c 60%, #7f1d1d 100%);
            box-shadow: 0 0 35px rgba(239, 68, 68, 0.7);
            animation: orb-pulsing 1.8s infinite;
        }
        @keyframes orb-pulsing {
            0% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.7); }
            50% { transform: scale(1.06); box-shadow: 0 0 0 16px rgba(239, 68, 68, 0); }
            100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }

        /* Equalizer Waveform Bars */
        .modal-equalizer {
            display: flex;
            align-items: center;
            gap: 4px;
            height: 24px;
            margin-top: 14px;
        }
        .eq-bar {
            width: 4px;
            height: 6px;
            background: var(--accent-cyan);
            border-radius: 2px;
            transition: height 0.1s ease;
        }
        .recording .eq-bar:nth-child(1) { animation: eq-bounce 0.8s infinite 0.1s; }
        .recording .eq-bar:nth-child(2) { animation: eq-bounce 0.7s infinite 0.2s; }
        .recording .eq-bar:nth-child(3) { animation: eq-bounce 0.9s infinite 0.05s; }
        .recording .eq-bar:nth-child(4) { animation: eq-bounce 1.1s infinite 0.15s; }
        .recording .eq-bar:nth-child(5) { animation: eq-bounce 0.6s infinite 0.25s; }
        .recording .eq-bar:nth-child(6) { animation: eq-bounce 0.85s infinite 0.12s; }
        .recording .eq-bar:nth-child(7) { animation: eq-bounce 0.75s infinite 0.18s; }
        @keyframes eq-bounce {
            0%, 100% { height: 6px; }
            50% { height: 22px; }
        }

        /* Live Speech to Text Field */
        .modal-transcript-box {
            background: rgba(8, 14, 25, 0.85);
            border: 1px solid rgba(56, 189, 248, 0.3);
            border-radius: 12px;
            padding: 14px;
            min-height: 85px;
            margin-bottom: 16px;
            display: flex;
            flex-direction: column;
            justify-content: center;
            text-align: center;
        }
        .transcript-label {
            font-size: 10px;
            font-family: monospace;
            color: #64748b;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 6px;
        }
        .transcript-text {
            font-size: 16px;
            color: #f8fafc;
            font-weight: 600;
            line-height: 1.4;
            min-height: 24px;
        }
        .transcript-cursor {
            display: inline-block;
            width: 8px;
            height: 17px;
            background: var(--accent-cyan);
            vertical-align: middle;
            margin-left: 4px;
            animation: cursor-blink 0.9s infinite;
        }
        @keyframes cursor-blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0; }
        }

        /* Chips for instant test */
        .modal-chips-section {
            margin-bottom: 18px;
        }
        .modal-chips-label {
            font-size: 11px;
            color: #94a3b8;
            margin-bottom: 8px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .modal-chips-grid {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
        }
        .test-chip {
            background: rgba(30, 41, 59, 0.7);
            border: 1px solid rgba(56, 189, 248, 0.2);
            color: #cbd5e1;
            padding: 7px 11px;
            border-radius: 8px;
            font-size: 12px;
            cursor: pointer;
            transition: all 0.15s ease;
            touch-action: manipulation;
            display: inline-flex;
            align-items: center;
            gap: 7px;
        }
        .test-chip svg {
            color: var(--accent-cyan);
            flex-shrink: 0;
        }
        .test-chip:hover, .test-chip:active {
            background: rgba(56, 189, 248, 0.22);
            border-color: var(--accent-cyan);
            color: #fff;
        }

        /* Modal Footer */
        .modal-footer-tech {
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-top: 1px solid rgba(52, 83, 107, 0.4);
            padding-top: 14px;
            gap: 10px;
            flex-wrap: wrap;
        }
        .modal-voice-info {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 11px;
            color: #94a3b8;
        }
        .modal-actions {
            display: flex;
            gap: 8px;
            width: auto;
        }
        .btn-tech-cancel {
            background: rgba(51, 65, 85, 0.4);
            border: 1px solid #475569;
            color: #cbd5e1;
            padding: 8px 16px;
            border-radius: 8px;
            font-size: 12.5px;
            cursor: pointer;
            touch-action: manipulation;
        }
        .btn-tech-cancel:hover {
            background: rgba(71, 85, 105, 0.6);
            color: #fff;
        }
        .btn-tech-submit {
            background: linear-gradient(135deg, #0284c7, #0369a1);
            border: none;
            color: #fff;
            padding: 8px 20px;
            border-radius: 8px;
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            box-shadow: 0 0 12px rgba(2, 132, 199, 0.4);
            touch-action: manipulation;
        }
        .btn-tech-submit:hover {
            background: linear-gradient(135deg, #0ea5e9, #0284c7);
        }

        /* Hidden audio player for automatic Darkman playback */
        #audioPlayer {
            display: none;
        }

        /* ============================================================ */
        /* RESPONSIVE DESIGN FOR TABLETS & SMARTPHONES (MOBILE FIRST)   */
        /* ============================================================ */

        /* Tablets & Medium Screens (<= 992px) */
        @media (max-width: 992px) {
            .sidebar {
                position: fixed;
                top: 0;
                bottom: 0;
                left: 0;
                transform: translateX(-100%);
                box-shadow: 10px 0 30px rgba(0, 0, 0, 0.8);
            }
            .sidebar.open {
                transform: translateX(0);
            }
            .mobile-hamburger-btn {
                display: flex;
            }
            .top-navbar {
                padding: 0 16px;
            }
            .dashboard-canvas {
                padding: 16px;
            }
            .overview-card {
                padding: 16px;
            }
        }

        /* Mobile Screens (<= 840px) - Header Flow & Voice Bar */
        @media (max-width: 840px) {
            .overview-header {
                flex-direction: column;
                align-items: stretch;
                gap: 12px;
            }
            .overview-header-actions {
                display: flex;
                align-items: center;
                justify-content: flex-end;
                width: 100%;
                gap: 10px;
            }

            /* Voice command bar expands to full width on mobile below title */
            .voice-command-bar {
                max-width: 100%;
                margin: 0;
                width: 100%;
                padding: 5px 8px 5px 14px;
            }
            .voice-kbd-shortcut {
                display: none; /* Hide Ctrl+K on touch screens */
            }
            .mic-btn, .menu-btn {
                width: 38px;
                height: 38px; /* Larger touch targets on mobile */
            }

            /* Stacking verdict card */
            .overview-verdict {
                grid-template-columns: 1fr;
                gap: 14px;
                padding: 14px;
            }
            .verdict-divider {
                width: 100%;
                height: 1px;
            }
            .overview-verdict-main {
                padding-bottom: 2px;
            }
        }

        /* Small Smartphone Screens (<= 520px) */
        @media (max-width: 520px) {
            .dashboard-canvas {
                padding: 12px 10px 40px;
            }
            .top-navbar {
                padding: 0 12px;
                height: 48px;
            }
            .breadcrumb-trail span:first-child {
                display: none; /* Hide admin.gadnet prefix on small screens */
            }
            .voice-mode-badge {
                font-size: 10px;
                padding: 2px 7px;
            }
            .overview-card {
                padding: 12px;
                border-radius: 12px;
            }
            .overview-title {
                font-size: 16px;
            }
            .period-select {
                padding: 4px 8px;
                font-size: 11px;
            }
            .hero-live {
                padding: 4px 8px;
                font-size: 11px;
            }
            .voice-command-input {
                font-size: 13px;
            }
            .voice-command-input::placeholder {
                font-size: 12px;
            }
            .overview-headline {
                font-size: 17px;
            }
            .news-title-link {
                font-size: 12.5px;
                max-width: 100%;
                white-space: normal;
                line-height: 1.35;
            }
            .news-bottom-line {
                font-size: 10px;
            }
            .overview-stats-row {
                grid-template-columns: 1fr;
                gap: 8px;
            }
            .overview-chip {
                padding: 10px 12px;
            }
            .overview-chip .value {
                font-size: 16px;
            }

            /* Modal adjustments on small phones */
            .voice-tech-modal {
                padding: 18px 14px;
                border-radius: 14px;
            }
            .modal-pulse-orb {
                width: 68px;
                height: 68px;
            }
            .modal-pulse-orb svg {
                width: 28px;
                height: 28px;
            }
            .modal-transcript-box {
                padding: 10px;
                min-height: 70px;
            }
            .transcript-text {
                font-size: 15px;
            }
            .modal-chips-grid {
                gap: 4px;
            }
            .test-chip {
                padding: 6px 9px;
                font-size: 11px;
            }
            .modal-footer-tech {
                flex-direction: column-reverse;
                align-items: stretch;
            }
            .modal-actions {
                width: 100%;
            }
            .btn-tech-cancel, .btn-tech-submit {
                flex: 1;
                text-align: center;
                padding: 9px 0;
            }
            .modal-voice-info {
                justify-content: center;
                margin-top: 4px;
            }

            .voice-feedback-toast {
                left: 12px;
                right: 12px;
                bottom: 14px;
                padding: 10px 12px;
            }
        }
    </style>
</head>
<body>

    <!-- Mobile Sidebar Backdrop Overlay -->
    <div class="sidebar-overlay" id="sidebarOverlay"></div>

    <!-- Sidebar Navigation matching admin.gadnet -->
    <aside class="sidebar" id="sidebarNav">
        <a href="#" class="sidebar-brand">
            <div class="sidebar-logo">G</div>
            <div>
                <div class="sidebar-title">admin.gadnet</div>
                <div class="sidebar-subtitle">Zero-Trust Router</div>
            </div>
        </a>

        <nav class="sidebar-nav">
            <div class="sidebar-section-title">Nawigacja</div>
            <a href="#" class="sidebar-link active">
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
                Dashboard
            </a>
            <a href="#" class="sidebar-link">
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><polygon points="1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6"></polygon><line x1="8" y1="2" x2="8" y2="18"></line><line x1="16" y1="6" x2="16" y2="22"></line></svg>
                Mapa Sieci
            </a>
            <a href="#" class="sidebar-link">
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>
                Urządzenia
            </a>
            <a href="#" class="sidebar-link">
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                Bezpieczeństwo
            </a>
            <a href="#" class="sidebar-link">
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>
                Ustawienia
            </a>
        </nav>
    </aside>

    <!-- Main Content Area -->
    <div class="main-wrapper">
        <!-- Top Navbar with Mobile Hamburger Button -->
        <header class="top-navbar">
            <div class="top-navbar-left">
                <button type="button" class="mobile-hamburger-btn" id="mobileMenuBtn" aria-label="Otwórz menu mobilne">
                    <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="12" x2="21" y2="12"></line><line x1="3" y1="6" x2="21" y2="6"></line><line x1="3" y1="18" x2="21" y2="18"></line></svg>
                </button>
                <div class="breadcrumb-trail">
                    <span>admin.gadnet</span>
                    <span>/</span>
                    <strong>Security</strong>
                </div>
            </div>
            <div class="top-status-pills">
                <div class="voice-mode-badge" title="Model neuronowy Piper TTS w gotowości">
                    <span class="dot"></span>
                    <span>DARKMAN (PL)</span>
                </div>
            </div>
        </header>

        <!-- Dashboard Canvas -->
        <main class="dashboard-canvas">
            
            <!-- THE EXACT SECTION FROM SCREENSHOT WITH VOICE COMMAND BAR IN RED-CIRCLED SPOT -->
            <section class="overview-card" id="overview">
                
                <!-- Header with Voice Command Bar on Left/Center and Live Controls on Right -->
                <div class="overview-header">
                    
                    <!-- COMMAND BAR & MIC PLACED DIRECTLY IN THE RED CIRCLED AREA -->
                    <div class="voice-command-bar" id="gnVoiceBar">
                        <svg class="voice-search-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
                            <circle cx="11" cy="11" r="8"></circle>
                            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                        </svg>
                        
                        <input type="text" id="voiceCommandInput" class="voice-command-input" placeholder="Wydaj polecenie routerowi lub kliknij mikrofon..." autocomplete="off" spellcheck="false">
                        
                        <kbd class="voice-kbd-shortcut">Ctrl+K</kbd>

                        <div class="voice-bar-buttons">
                            <!-- Microphone Button -->
                            <button type="button" id="micBtn" class="mic-btn" title="Kliknij, aby mówić (Asystent głosowy)" aria-label="Włącz nasłuchiwanie głosu">
                                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                    <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"></path>
                                    <path d="M19 10v2a7 7 0 0 1-14 0v-2"></path>
                                    <line x1="12" y1="19" x2="12" y2="22"></line>
                                </svg>
                            </button>

                            <!-- Temporary Quick Commands Menu Button -->
                            <div class="quick-menu-wrap">
                                <button type="button" id="quickMenuBtn" class="menu-btn" title="Przykładowe polecenia testowe" aria-label="Menu przykładowych poleceń">
                                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                        <line x1="4" y1="6" x2="20" y2="6"></line>
                                        <line x1="4" y1="12" x2="20" y2="12"></line>
                                        <line x1="4" y1="18" x2="20" y2="18"></line>
                                    </svg>
                                </button>

                                <!-- Dropdown list with Tabs (History + Test Samples) -->
                                <div id="quickMenuDropdown" class="quick-dropdown">
                                    <div class="dropdown-tabs">
                                        <button type="button" class="dropdown-tab-btn active" id="tabHistoryBtn">Historia (ostatnie 10)</button>
                                        <button type="button" class="dropdown-tab-btn" id="tabSamplesBtn">Wzorce testowe</button>
                                    </div>

                                    <!-- TAB 1: HISTORY -->
                                    <div id="paneHistory" class="dropdown-pane">
                                        <div class="dropdown-header">
                                            <span>OSTATNIE POLECENIA</span>
                                            <button type="button" id="clearHistoryBtn" class="clear-history-btn" title="Usuń całą historię poleceń routera">
                                                <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                                                <span>Wyczyść</span>
                                            </button>
                                        </div>
                                        <ul class="dropdown-list" id="voiceHistoryList">
                                            <!-- Dynamically populated or empty message -->
                                        </ul>
                                    </div>

                                    <!-- TAB 2: TEST SAMPLES -->
                                    <div id="paneSamples" class="dropdown-pane" style="display: none;">
                                        <div class="dropdown-header">
                                            <span>POLECENIA TESTOWE (KLIKNIJ)</span>
                                            <span class="dropdown-badge">Darkman</span>
                                        </div>
                                        <ul class="dropdown-list" id="testCommandsList">
                                            <li data-cmd="Zablokuj konsolę na godzinę">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="12" x2="10" y2="12"></line><line x1="8" y1="10" x2="8" y2="14"></line><line x1="15" y1="13" x2="15.01" y2="13"></line><line x1="18" y1="11" x2="18.01" y2="11"></line><rect x="2" y="6" width="20" height="12" rx="2"></rect></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Zablokuj konsolę na godzinę</strong>
                                                    <small>NFTables DROP, strefa isolation</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Odetnij internet młodemu na 30 minut">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Odetnij internet młodemu na 30 minut</strong>
                                                    <small>Koniugacja: Maćkowi na pół godziny</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Zablokuj YouTube Tomkowi na 45 minut">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2.18" ry="2.18"></rect><polygon points="10 8 16 12 10 16 10 8"></polygon></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Zablokuj YouTube Tomkowi na 45 minut</strong>
                                                    <small>DNS filter: kategoria Jutuba</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Przenieś laptop do strefy kwarantanny">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Przenieś laptop do strefy kwarantanny</strong>
                                                    <small>VLAN isolation & traffic block</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Wstrzymaj internet na godzinę">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="10" y1="15" x2="10" y2="9"></line><line x1="14" y1="15" x2="14" y2="9"></line></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Wstrzymaj internet na godzinę</strong>
                                                    <small>Globalna pauza dostępu do sieci</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Włącz pełną ochronę sieci domowej">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Włącz pełną ochronę sieci domowej</strong>
                                                    <small>Profil policy: full_protection</small>
                                                </div>
                                            </li>
                                            <li data-cmd="Podaj status sieci i alerty">
                                                <div class="cmd-icon-box">
                                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>
                                                </div>
                                                <div class="cmd-info">
                                                    <strong>Podaj status sieci i alerty</strong>
                                                    <small>Diagnostyka zero-trust routera</small>
                                                </div>
                                            </li>
                                        </ul>
                                    </div>

                                    <!-- SECURITY INFO BANNER (ZERO-TRUST COMPLIANCE) -->
                                    <div class="dropdown-security-note">
                                        <div class="note-icon" title="Informacja o bezpieczeństwie">
                                            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                                                <circle cx="12" cy="12" r="10"></circle>
                                                <line x1="12" y1="16" x2="12" y2="12"></line>
                                                <line x1="12" y1="8" x2="12.01" y2="8"></line>
                                            </svg>
                                        </div>
                                        <div class="note-content">
                                            <strong>Bezpieczeństwo systemu Zero-Trust</strong>
                                            <span>Ze względów bezpieczeństwa routera asystent nie jest ogólnym agentem AI do swobodnych rozmów. Przyjmuje wyłącznie precyzyjne, deterministyczne polecenia sieciowe.</span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Right Controls from Screenshot: Live & Last 30 minutes -->
                    <div class="overview-header-actions">
                        <div class="hero-live">
                            <span class="hero-live-dot"></span>
                            <span>Live</span>
                        </div>
                        <select class="period-select" aria-label="Zakres czasu">
                            <option selected>Last 30 minutes</option>
                            <option>Last hour</option>
                            <option>Last 6 hours</option>
                            <option>Last 24 hours</option>
                        </select>
                    </div>

                </div>

                <!-- THE EXACT VERDICT & SECURITY NEWS CARD FROM SCREENSHOT -->
                <div class="overview-verdict">
                    
                    <!-- Left Column: NETWORK SAFETY -->
                    <div class="overview-verdict-main">
                        <div class="verdict-shield-wrap">
                            <img src="/static/images/gadnet-home/gadnet-home-protection.svg" alt="Protection" class="verdict-shield-icon" width="42" height="42">
                            <span class="verdict-status-dot" id="verdictStatusDot"></span>
                        </div>
                        <div>
                            <div class="overview-kicker">NETWORK SAFETY</div>
                            <div class="overview-headline" id="verdictHeadline">All good</div>
                            <div class="overview-detail" id="verdictDetail">Your network is protected.</div>
                        </div>
                    </div>

                    <!-- Vertical separator (turns horizontal on mobile) -->
                    <div class="verdict-divider"></div>

                    <!-- Right Column: Security around the world -->
                    <div class="security-news-card">
                        <div class="news-header-line">
                            <span class="overview-kicker" style="color: #64748b;">Security around the world</span>
                            <div class="news-nav-controls">
                                <button type="button" class="news-nav-btn" title="Poprzednia wiadomość">&lt;</button>
                                <span>1 / 45</span>
                                <button type="button" class="news-nav-btn" title="Następna wiadomość">&gt;</button>
                            </div>
                        </div>

                        <a href="https://www.bleepingcomputer.com" target="_blank" rel="noopener" class="news-title-link">
                            Apache HTTP Server patches critical HTTP/2 remote code execution flaw ↗
                        </a>

                        <div class="news-meta-row">
                            <span class="news-badge">News</span>
                            <span>BleepingComputer · 12 Nov 2026</span>
                            <span class="news-unread-label">Unread</span>
                        </div>

                        <div class="news-bottom-line">
                            <span>Enabled sources: 3 / 3 · Fetched: 12/11/2026, 20:46:44 · Saved locally.</span>
                            <div class="news-action-icons">
                                <button type="button" class="news-icon-btn" title="Oznacz jako przeczytane">
                                    <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg>
                                </button>
                                <button type="button" class="news-icon-btn" title="Usuń wiadomość">
                                    <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
                                </button>
                                <button type="button" class="news-icon-btn" title="Menu opcji">
                                    <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2"><line x1="4" y1="6" x2="20" y2="6"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="18" x2="20" y2="18"></line></svg>
                                </button>
                            </div>
                        </div>
                    </div>

                </div>

                <!-- Stats Overview Row -->
                <div class="overview-stats-row">
                    <div class="overview-chip">
                        <div class="kicker">Internet</div>
                        <div class="value">Online (DoQ)</div>
                        <div class="note">DNS over QUIC szyfrowane z zerowym wyciekiem</div>
                    </div>
                    <div class="overview-chip">
                        <div class="kicker">Zablokowane zdarzenia (24h)</div>
                        <div class="value" style="color: #38bdf8;">1,428</div>
                        <div class="note">Zatrzymane próby połączeń i telemetria</div>
                    </div>
                    <div class="overview-chip">
                        <div class="kicker">Aktywne urządzenia</div>
                        <div class="value" style="color: #10b981;">5 online</div>
                        <div class="note">Xbox, Telefon Maćka, Laptop Dell, TV, Tablet</div>
                    </div>
                </div>

            </section>
        </main>
    </div>

    <!-- TECHNICAL GADNET VOICE RECOGNITION POPUP MODAL -->
    <div id="voiceModal" class="voice-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="voiceModalTitle">
        <div class="voice-tech-modal">
            
            <div class="modal-header-tech">
                <div class="modal-tech-tag" id="voiceModalTitle">
                    <span class="tag-dot"></span>
                    <span>GADNET NEURAL ASSISTANT // DARKMAN</span>
                </div>
                <button type="button" id="modalCloseBtn" class="modal-close-btn" aria-label="Zamknij">&times;</button>
            </div>

            <!-- Pulsing Mic Orb & Waveform -->
            <div class="modal-mic-center">
                <div id="modalOrb" class="modal-pulse-orb recording" title="Dotknij, aby zatrzymać / wznowić nasłuch">
                    <svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"></path>
                        <path d="M19 10v2a7 7 0 0 1-14 0v-2"></path>
                        <line x1="12" y1="19" x2="12" y2="22"></line>
                    </svg>
                </div>

                <!-- Animated Equalizer Bars -->
                <div class="modal-equalizer recording">
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                    <div class="eq-bar"></div>
                </div>
            </div>

            <!-- Live Speech-to-Text Container -->
            <div class="modal-transcript-box">
                <div class="transcript-label" id="modalStatusLabel">Słucham... mów teraz do mikrofonu:</div>
                <div class="transcript-text" id="modalTranscript">
                    <span id="transcriptWords">Mów teraz...</span><span class="transcript-cursor"></span>
                </div>
            </div>

            <!-- Fast Quick-Test Chips -->
            <div class="modal-chips-section">
                <div class="modal-chips-label">
                    <span>Szybki test poleceń głosowych (dotknij, aby zasymulować mowę):</span>
                    <span style="font-family: monospace; color: var(--accent-cyan);">Zero-Trust</span>
                </div>
                <div class="modal-chips-grid">
                    <button type="button" class="test-chip" data-speak="Zablokuj konsolę na godzinę">
                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="12" x2="10" y2="12"></line><line x1="8" y1="10" x2="8" y2="14"></line><line x1="15" y1="13" x2="15.01" y2="13"></line><line x1="18" y1="11" x2="18.01" y2="11"></line><rect x="2" y="6" width="20" height="12" rx="2"></rect></svg>
                        <span>Zablokuj konsolę na godzinę</span>
                    </button>
                    <button type="button" class="test-chip" data-speak="Odetnij internet młodemu na 30 minut">
                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>
                        <span>Odetnij internet młodemu</span>
                    </button>
                    <button type="button" class="test-chip" data-speak="Zablokuj YouTube Tomkowi na 45 minut">
                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2.18" ry="2.18"></rect><polygon points="10 8 16 12 10 16 10 8"></polygon></svg>
                        <span>Zablokuj YouTube</span>
                    </button>
                    <button type="button" class="test-chip" data-speak="Przenieś laptop do strefy kwarantanny">
                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                        <span>Przenieś laptop do kwarantanny</span>
                    </button>
                    <button type="button" class="test-chip" data-speak="Włącz pełną ochronę sieci domowej">
                        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline></svg>
                        <span>Włącz pełną ochronę</span>
                    </button>
                </div>
            </div>

            <!-- Modal Footer -->
            <div class="modal-footer-tech">
                <div class="modal-voice-info">
                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#10b981" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                    <span>Biometria: Windows Hello / Passkey OK</span>
                </div>
                <div class="modal-actions">
                    <button type="button" id="modalCancelBtn" class="btn-tech-cancel">Anuluj</button>
                    <button type="button" id="modalSubmitBtn" class="btn-tech-submit">Wykonaj polecenie</button>
                </div>
            </div>

        </div>
    </div>

    <!-- Feedback Toast -->
    <div id="voiceToast" class="voice-feedback-toast" role="status" aria-live="polite">
        <div class="toast-icon"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg></div>
        <div class="toast-content">
            <div class="toast-title">
                <span id="toastAction">Polecenie wykonane</span>
                <span class="toast-badge">Darkman Voice</span>
            </div>
            <div class="toast-text" id="toastMessage">Zablokowałem konsolę na godzinę.</div>
        </div>
    </div>

    <!-- Hidden audio element for voice playback -->
    <audio id="audioPlayer" preload="none"></audio>

    <script>
        const voiceInput = document.getElementById('voiceCommandInput');
        const micBtn = document.getElementById('micBtn');
        const quickMenuBtn = document.getElementById('quickMenuBtn');
        const quickMenuDropdown = document.getElementById('quickMenuDropdown');
        
        const voiceModal = document.getElementById('voiceModal');
        const modalCloseBtn = document.getElementById('modalCloseBtn');
        const modalCancelBtn = document.getElementById('modalCancelBtn');
        const modalSubmitBtn = document.getElementById('modalSubmitBtn');
        const modalOrb = document.getElementById('modalOrb');
        const modalStatusLabel = document.getElementById('modalStatusLabel');
        const transcriptWords = document.getElementById('transcriptWords');
        
        const mobileMenuBtn = document.getElementById('mobileMenuBtn');
        const sidebarNav = document.getElementById('sidebarNav');
        const sidebarOverlay = document.getElementById('sidebarOverlay');

        const voiceToast = document.getElementById('voiceToast');
        const toastAction = document.getElementById('toastAction');
        const toastMessage = document.getElementById('toastMessage');
        const audioPlayer = document.getElementById('audioPlayer');

        const verdictHeadline = document.getElementById('verdictHeadline');
        const verdictDetail = document.getElementById('verdictDetail');

        let isListening = false;
        let recognition = null;
        let activePrompt = "";

        // Mobile Sidebar Toggle
        if (mobileMenuBtn && sidebarNav && sidebarOverlay) {
            mobileMenuBtn.addEventListener('click', () => {
                sidebarNav.classList.toggle('open');
                sidebarOverlay.classList.toggle('active');
            });
            sidebarOverlay.addEventListener('click', () => {
                sidebarNav.classList.remove('open');
                sidebarOverlay.classList.remove('active');
            });
        }

        // Web Speech Recognition Initialization (Polish)
        const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (SpeechRecognition) {
            recognition = new SpeechRecognition();
            recognition.lang = 'pl-PL';
            recognition.continuous = false;
            recognition.interimResults = true;

            recognition.onstart = () => {
                isListening = true;
                modalOrb.classList.add('recording');
                micBtn.classList.add('listening');
                modalStatusLabel.textContent = "Słucham... mów teraz do mikrofonu:";
            };

            recognition.onresult = (event) => {
                let interimTranscript = '';
                let finalTranscript = '';

                for (let i = event.resultIndex; i < event.results.length; ++i) {
                    if (event.results[i].isFinal) {
                        finalTranscript += event.results[i][0].transcript;
                    } else {
                        interimTranscript += event.results[i][0].transcript;
                    }
                }

                const liveText = finalTranscript || interimTranscript;
                if (liveText) {
                    activePrompt = liveText;
                    transcriptWords.textContent = liveText;
                    voiceInput.value = liveText;
                }
            };

            recognition.onerror = (event) => {
                console.warn("Speech recognition error:", event.error);
                if (event.error === 'not-allowed') {
                    modalStatusLabel.textContent = "Brak dostępu do mikrofonu. Kliknij przycisk poniżej, aby przetestować:";
                }
            };

            recognition.onend = () => {
                isListening = false;
                micBtn.classList.remove('listening');
                if (activePrompt.trim().length > 3) {
                    modalStatusLabel.textContent = "Rozpoznano. Przetwarzanie...";
                    setTimeout(() => {
                        executeCommand(activePrompt);
                    }, 400);
                } else {
                    modalStatusLabel.textContent = "Dotknij jedno z przykładowych zdań lub powiedz komendę:";
                }
            };
        }

        // Open Voice Modal
        function openVoiceModal() {
            activePrompt = "";
            transcriptWords.textContent = "Mów teraz...";
            voiceModal.classList.add('active');
            quickMenuDropdown.classList.remove('active');

            if (recognition) {
                try {
                    recognition.start();
                } catch (e) {
                    console.log("Recognition already active or restarting:", e);
                }
            } else {
                modalStatusLabel.textContent = "Wprowadź tekst lub dotknij przycisków testowych poniżej:";
            }
        }

        // Close Voice Modal
        function closeVoiceModal() {
            voiceModal.classList.remove('active');
            modalOrb.classList.remove('recording');
            micBtn.classList.remove('listening');
            if (recognition && isListening) {
                try { recognition.stop(); } catch (e) {}
            }
        }

        micBtn.addEventListener('click', openVoiceModal);
        modalCloseBtn.addEventListener('click', closeVoiceModal);
        modalCancelBtn.addEventListener('click', closeVoiceModal);

        // Click on orb toggles recording
        modalOrb.addEventListener('click', () => {
            if (isListening && recognition) {
                recognition.stop();
            } else if (recognition) {
                recognition.start();
            }
        });

        // Submit button in modal
        modalSubmitBtn.addEventListener('click', () => {
            if (activePrompt.trim()) {
                executeCommand(activePrompt);
            } else if (voiceInput.value.trim()) {
                executeCommand(voiceInput.value.trim());
            } else {
                executeCommand("Zablokuj konsolę na godzinę");
            }
        });

        // Test chips click
        document.querySelectorAll('.test-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                const phrase = chip.getAttribute('data-speak');
                activePrompt = phrase;
                transcriptWords.textContent = phrase;
                voiceInput.value = phrase;
                modalStatusLabel.textContent = "Wysyłanie polecenia...";
                setTimeout(() => {
                    executeCommand(phrase);
                }, 300);
            });
        });

        // Dropdown Tabs and History Controls
        const tabHistoryBtn = document.getElementById('tabHistoryBtn');
        const tabSamplesBtn = document.getElementById('tabSamplesBtn');
        const paneHistory = document.getElementById('paneHistory');
        const paneSamples = document.getElementById('paneSamples');
        const clearHistoryBtn = document.getElementById('clearHistoryBtn');
        const voiceHistoryList = document.getElementById('voiceHistoryList');

        let voiceHistory = [];

        // Tab switching
        tabHistoryBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            tabHistoryBtn.classList.add('active');
            tabSamplesBtn.classList.remove('active');
            paneHistory.style.display = 'block';
            paneSamples.style.display = 'none';
        });

        tabSamplesBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            tabSamplesBtn.classList.add('active');
            tabHistoryBtn.classList.remove('active');
            paneSamples.style.display = 'block';
            paneHistory.style.display = 'none';
        });

        // Fetch command history from server
        async function fetchHistory() {
            try {
                const res = await fetch('/api/history');
                const data = await res.json();
                if (data && Array.isArray(data.history)) {
                    voiceHistory = data.history;
                    renderHistory();
                }
            } catch (err) {
                console.warn("Nie udało się pobrać historii:", err);
            }
        }

        // Render command history (up to 10 items)
        function renderHistory() {
            if (!voiceHistoryList) return;
            if (!voiceHistory || voiceHistory.length === 0) {
                voiceHistoryList.innerHTML = `
                    <li class="empty-history">
                        Brak wcześniejszych poleceń routera.<br>
                        <span style="font-size:10.5px;color:#475569;">Wypowiedz lub wpisz komendę, a pojawi się tutaj.</span>
                    </li>
                `;
                return;
            }

            voiceHistoryList.innerHTML = voiceHistory.slice(0, 10).map(item => {
                const safePrompt = (item.prompt || '').replace(/"/g, '&quot;');
                const isOk = item.success !== false;
                const iconSvg = isOk
                    ? `<div class="cmd-icon-box success" title="Wykonano pomyślnie"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polyline></svg></div>`
                    : `<div class="cmd-icon-box warning" title="Nierozpoznane polecenie"><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg></div>`;
                const timeStr = item.timestamp || '';
                const actionStr = item.action || (isOk ? 'wykonano' : 'nierozpoznana');
                return `
                    <li data-cmd="${safePrompt}">
                        ${iconSvg}
                        <div class="cmd-info" style="flex:1;">
                            <strong>${safePrompt}</strong>
                            <div class="cmd-meta">
                                <span class="cmd-status-dot ${isOk ? '' : 'error'}"></span>
                                <span>${timeStr}</span>
                                <span>•</span>
                                <span style="color:#94a3b8;">${actionStr}</span>
                            </div>
                        </div>
                    </li>
                `;
            }).join('');

            // Attach click listeners to history items
            voiceHistoryList.querySelectorAll('li[data-cmd]').forEach(item => {
                item.addEventListener('click', () => {
                    const cmd = item.getAttribute('data-cmd');
                    quickMenuDropdown.classList.remove('active');
                    executeCommand(cmd);
                });
            });
        }

        // Clear history button with audit logging on server
        clearHistoryBtn.addEventListener('click', async (e) => {
            e.stopPropagation();
            try {
                const res = await fetch('/api/history/clear', { method: 'POST' });
                const data = await res.json();
                voiceHistory = [];
                renderHistory();
                showToast("Historia wyczyszczona", "Dziennik ostatnich poleceń wyzerowany. Zdarzenie zostało zaaudytowane w systemie.", "success");
            } catch (err) {
                console.error("Błąd czyszczenia historii:", err);
                showToast("Błąd", "Nie udało się wyczyścić historii poleceń.", "warning");
            }
        });

        // Toggle Quick Commands Menu
        quickMenuBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            quickMenuDropdown.classList.toggle('active');
        });

        document.addEventListener('click', (e) => {
            if (!quickMenuDropdown.contains(e.target) && e.target !== quickMenuBtn) {
                quickMenuDropdown.classList.remove('active');
            }
        });

        // Test samples dropdown item selection
        document.querySelectorAll('#testCommandsList li').forEach(item => {
            item.addEventListener('click', () => {
                const cmd = item.getAttribute('data-cmd');
                quickMenuDropdown.classList.remove('active');
                executeCommand(cmd);
            });
        });

        // Keyboard navigation (Enter & Ctrl+K)
        voiceInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                const val = voiceInput.value.trim();
                if (val) executeCommand(val);
            }
        });

        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                voiceInput.focus();
                voiceInput.select();
            }
        });

        // Execute Command via Router Voice API (Darkman voice)
        async function executeCommand(commandText) {
            closeVoiceModal();
            // Clear input field immediately upon execution as requested
            voiceInput.value = '';

            showToast("Przetwarzanie...", `Wykonywanie polecenia przez router: "${commandText}"`);

            try {
                const response = await fetch('/api/parse', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        prompt: commandText,
                        has_windows_hello: true,
                        voice_id: 'darkman'  // Enforced Darkman standard broadcast voice
                    })
                });

                const data = await response.json();
                
                // Synchronize history if returned
                if (data && Array.isArray(data.history)) {
                    voiceHistory = data.history;
                    renderHistory();
                }

                if (data.success) {
                    const speech = data.tts_speech_text || data.response_message;
                    showToast("Zrealizowano (Darkman)", speech, "success");

                    // Update Network Safety card to reflect live action
                    verdictHeadline.textContent = "Akcja wykonana";
                    verdictDetail.textContent = speech;

                    // Play neural audio response
                    if (data.audio_base64) {
                        playBase64Wav(data.audio_base64);
                    }
                } else {
                    const hint = data.friendly_hint || "Spróbuj powiedzieć np.: 'Zablokuj konsolę na godzinę' lub 'Sprawdź status sieci'.";
                    showToast("Nie rozpoznano polecenia", hint, "warning");

                    // Update Network Safety card with helpful guidance
                    verdictHeadline.textContent = "Nie rozpoznano komendy";
                    verdictDetail.textContent = hint;

                    // Play friendly voice guidance if returned
                    if (data.audio_base64) {
                        playBase64Wav(data.audio_base64);
                    }
                }

            } catch (err) {
                console.error("Execution error:", err);
                showToast("Błąd połączenia", "Nie udało się połączyć z usługą asystenta routera.", "warning");
            }
        }

        // Initialize history on page load
        fetchHistory();

        // Audio WAV playback
        function playBase64Wav(base64Data) {
            try {
                audioPlayer.src = `data:audio/wav;base64,${base64Data}`;
                audioPlayer.play().catch(e => {
                    console.warn("Autoplay was blocked or audio error:", e);
                });
            } catch (e) {
                console.error("Audio playback error:", e);
            }
        }

        // Show Toast
        let toastTimeout = null;
        function showToast(action, msg, type = "success") {
            toastAction.textContent = action;
            toastMessage.textContent = msg;
            const toastIcon = document.querySelector('.toast-icon');
            const toastBadge = document.querySelector('.toast-badge');

            if (type === "warning") {
                toastIcon.innerHTML = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
                toastIcon.style.color = "#f59e0b";
                toastIcon.style.background = "rgba(245, 158, 11, 0.15)";
                toastIcon.style.borderColor = "rgba(245, 158, 11, 0.4)";
                voiceToast.style.borderColor = "#f59e0b";
                if (toastBadge) toastBadge.textContent = "Podpowiedź";
            } else {
                toastIcon.innerHTML = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
                toastIcon.style.color = "#10b981";
                toastIcon.style.background = "rgba(16, 185, 129, 0.15)";
                toastIcon.style.borderColor = "rgba(16, 185, 129, 0.4)";
                voiceToast.style.borderColor = "var(--accent-cyan)";
                if (toastBadge) toastBadge.textContent = "Darkman Voice";
            }

            voiceToast.classList.add('show');
            if (toastTimeout) clearTimeout(toastTimeout);
            toastTimeout = setTimeout(() => {
                voiceToast.classList.remove('show');
            }, 7000);
        }
    </script>
</body>
</html>
"""
