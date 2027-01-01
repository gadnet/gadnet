'use strict';

class ThemeManager {
    static _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    constructor() {
        this.STORAGE_KEY = 'gadnet-theme-preference';
        this.THEME_ATTRIBUTE = 'data-theme';
        this.themes = {
            LIGHT: 'light',
            DARK: 'dark',
            AUTO: 'auto'
        };

        this.currentTheme = this.getStoredTheme() || this.themes.DARK;
        this.mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');

        this.init();
    }

    init() {
        this.applyTheme(this.currentTheme);

        this.mediaQuery.addEventListener('change', this.handleSystemThemeChange.bind(this));

        this.createThemeSwitcher();

        window.addEventListener('storage', this.handleStorageChange.bind(this));

    }

    getStoredTheme() {
        try {
            const theme = localStorage.getItem(this.STORAGE_KEY);
            return Object.values(this.themes).includes(theme) ? theme : null;
        } catch (error) {
            console.warn('Failed to read theme preference from localStorage:', error);
            return null;
        }
    }

    setStoredTheme(theme) {
        try {
            localStorage.setItem(this.STORAGE_KEY, theme);
        } catch (error) {
            console.warn('Failed to store theme preference:', error);
        }
    }

    getEffectiveTheme(theme = this.currentTheme) {
        if (theme === this.themes.AUTO) {
            return this.mediaQuery.matches ? this.themes.DARK : this.themes.LIGHT;
        }
        return theme;
    }

    applyTheme(theme) {
        const effectiveTheme = this.getEffectiveTheme(theme);
        const documentElement = document.documentElement;

        documentElement.setAttribute(this.THEME_ATTRIBUTE, effectiveTheme);
        const colorScheme = document.querySelector('meta[name="color-scheme"]');
        if (colorScheme) colorScheme.content = effectiveTheme;

        this.updateThemeColor(effectiveTheme);

        this.updateManifestTheme(effectiveTheme);

        this.dispatchThemeChangeEvent(effectiveTheme);
    }

    updateThemeColor(theme) {
        let themeColorMeta = document.querySelector('meta[name="theme-color"]');

        if (!themeColorMeta) {
            themeColorMeta = document.createElement('meta');
            themeColorMeta.name = 'theme-color';
            document.head.appendChild(themeColorMeta);
        }

        themeColorMeta.content = '#0b1626';
    }

    updateManifestTheme(theme) {
        const manifestLink = document.querySelector('link[rel="manifest"]');
        if (!manifestLink) return;

        try {
            console.debug(`Theme applied to PWA: ${theme}`);
        } catch (error) {
            console.warn('Failed to update manifest theme:', error);
        }
    }

    setTheme(theme) {
        if (!Object.values(this.themes).includes(theme)) {
            console.warn(`Invalid theme: ${theme}`);
            return;
        }

        this.currentTheme = theme;
        this.setStoredTheme(theme);
        this.applyTheme(theme);

        this.updateThemeSwitcher();

    }

    toggleTheme() {
        const effectiveTheme = this.getEffectiveTheme();
        const newTheme = effectiveTheme === this.themes.DARK ? this.themes.LIGHT : this.themes.DARK;
        this.setTheme(newTheme);
    }

    handleSystemThemeChange(event) {
        if (this.currentTheme === this.themes.AUTO) {
            this.applyTheme(this.themes.AUTO);
            this.updateThemeSwitcher();
        }
    }

    handleStorageChange(event) {
        if (event.key === this.STORAGE_KEY && event.newValue !== this.currentTheme) {
            this.currentTheme = Object.values(this.themes).includes(event.newValue)
                ? event.newValue : this.themes.DARK;
            this.applyTheme(this.currentTheme);
            this.updateThemeSwitcher();
        }
    }

    createThemeSwitcher() {
        const containers = document.querySelectorAll('.theme-switcher-container, [data-theme-switcher]');

        containers.forEach(container => {
            const switcher = this.createSwitcherElement();
            container.appendChild(switcher);
        });
    }

    createSwitcherElement() {
        const switcher = document.createElement('div');
        switcher.className = 'theme-switcher';

        const toggle = document.createElement('button');
        toggle.className = 'theme-toggle';
        toggle.setAttribute('aria-label', ThemeManager._('theme.toggleAria', 'Toggle dark mode'));
        toggle.setAttribute('title', ThemeManager._('theme.toggleTitle', 'Toggle between light and dark theme'));

        const slider = document.createElement('div');
        slider.className = 'theme-toggle-slider';

        const lightIcon = document.createElement('img');
        lightIcon.src = '/static/images/icons/16/sun.png';
        lightIcon.alt = ThemeManager._('theme.light', 'Light mode');
        lightIcon.setAttribute('aria-hidden', 'true');

        const darkIcon = document.createElement('img');
        darkIcon.src = '/static/images/icons/16/moon.png';
        darkIcon.alt = ThemeManager._('theme.dark', 'Dark mode');
        darkIcon.setAttribute('aria-hidden', 'true');

        slider.appendChild(lightIcon);
        slider.appendChild(darkIcon);
        toggle.appendChild(slider);

        const label = document.createElement('span');
        label.className = 'theme-label';
        label.textContent = ThemeManager._('theme.dark', 'Dark mode');

        toggle.addEventListener('click', () => {
            this.toggleTheme();
        });

        toggle.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                this.toggleTheme();
            }
        });

        switcher.appendChild(toggle);
        switcher.appendChild(label);

        this.updateSwitcherElement(switcher);

        return switcher;
    }

    updateThemeSwitcher() {
        const switchers = document.querySelectorAll('.theme-switcher');
        switchers.forEach(switcher => {
            this.updateSwitcherElement(switcher);
        });
    }

    updateSwitcherElement(switcher) {
        const toggle = switcher.querySelector('.theme-toggle');
        const label = switcher.querySelector('.theme-label');
        const effectiveTheme = this.getEffectiveTheme();

        if (toggle && label) {
            const isDark = effectiveTheme === this.themes.DARK;

            toggle.setAttribute('aria-pressed', isDark.toString());
            toggle.setAttribute('aria-label',
                isDark
                    ? ThemeManager._('theme.switchToLight', 'Switch to light mode')
                    : ThemeManager._('theme.switchToDark', 'Switch to dark mode')
            );

            label.textContent = isDark
                ? ThemeManager._('theme.light', 'Light mode')
                : ThemeManager._('theme.dark', 'Dark mode');

            const slider = toggle.querySelector('.theme-toggle-slider');
            if (slider) {
                const lightIcon = slider.children[0];
                const darkIcon = slider.children[1];

                if (lightIcon && darkIcon) {
                    lightIcon.style.display = isDark ? 'none' : 'flex';
                    darkIcon.style.display = isDark ? 'flex' : 'none';
                }
            }
        }
    }

    dispatchThemeChangeEvent(theme) {
        const event = new CustomEvent('themechange', {
            detail: {
                theme: theme,
                preference: this.currentTheme,
                timestamp: Date.now()
            }
        });

        document.dispatchEvent(event);
    }

}

let themeManager = null;

if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
            themeManager = new ThemeManager();
            if (typeof window !== 'undefined') {
                window.themeManager = themeManager;
            }
        });
    } else {
        themeManager = new ThemeManager();
        if (typeof window !== 'undefined') {
            window.themeManager = themeManager;
        }
    }
}

if (typeof window !== 'undefined') {
    window.ThemeManager = ThemeManager;
}

document.addEventListener('DOMContentLoaded', function() {
    const themeToggle = document.getElementById('themeToggle');
    if (themeToggle) {
        themeToggle.addEventListener('click', function() {
            if (window.themeManager) window.themeManager.toggleTheme();
        });
    }
});
