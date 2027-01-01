'use strict';

(function() {
    const FocusTrap = {
        container: null,
        focusableElements: null,
        firstFocusable: null,
        lastFocusable: null,
        isActive: false,

        getFocusableElements: function(container) {
            const selector = [
                'a[href]:not([disabled]):not([tabindex="-1"])',
                'button:not([disabled]):not([tabindex="-1"])',
                'input:not([disabled]):not([tabindex="-1"])',
                'select:not([disabled]):not([tabindex="-1"])',
                'textarea:not([disabled]):not([tabindex="-1"])',
                '[tabindex]:not([tabindex="-1"]):not([disabled])'
            ].join(', ');
            return container.querySelectorAll(selector);
        },

        activate: function(container) {
            this.container = container;
            this.focusableElements = this.getFocusableElements(container);

            if (this.focusableElements.length === 0) {
                return;
            }

            this.firstFocusable = this.focusableElements[0];
            this.lastFocusable = this.focusableElements[this.focusableElements.length - 1];
            this.isActive = true;

            this.firstFocusable.focus();

            document.addEventListener('keydown', this.handleKeyDown);
        },

        deactivate: function() {
            this.isActive = false;
            document.removeEventListener('keydown', this.handleKeyDown);
            this.container = null;
            this.focusableElements = null;
            this.firstFocusable = null;
            this.lastFocusable = null;
        },

        handleKeyDown: function(e) {
            if (!FocusTrap.isActive || e.key !== 'Tab') {
                return;
            }

            if (e.shiftKey) {
                if (document.activeElement === FocusTrap.firstFocusable) {
                    e.preventDefault();
                    FocusTrap.lastFocusable.focus();
                }
            } else {
                if (document.activeElement === FocusTrap.lastFocusable) {
                    e.preventDefault();
                    FocusTrap.firstFocusable.focus();
                }
            }
        }
    };

    function centerActiveNavLink() {
        const sidebar = document.getElementById('adminSidebar');
        const nav = sidebar && sidebar.querySelector('.sidebar-nav');
        const active = nav && nav.querySelector('.sidebar-link.active');
        if (!nav || !active) {
            return;
        }
        const navRect = nav.getBoundingClientRect();
        const activeRect = active.getBoundingClientRect();
        nav.scrollTop += (activeRect.top - navRect.top)
            - (nav.clientHeight - active.offsetHeight) / 2;
    }

    function initSidebarTooltips(sidebar) {
        const tooltip = document.createElement('div');
        tooltip.id = 'sidebar-nav-tooltip';
        tooltip.className = 'sidebar-nav-tooltip';
        tooltip.setAttribute('role', 'tooltip');
        tooltip.hidden = true;
        document.body.appendChild(tooltip);
        let activeLink = null;

        function hide() {
            tooltip.hidden = true;
            if (activeLink) {
                const ids = (activeLink.getAttribute('aria-describedby') || '').split(/\s+/)
                    .filter(id => id && id !== tooltip.id);
                if (ids.length) activeLink.setAttribute('aria-describedby', ids.join(' '));
                else activeLink.removeAttribute('aria-describedby');
            }
            activeLink = null;
        }

        sidebar.querySelectorAll('.sidebar-link, .sidebar-footer-logout, .theme-toggle-btn').forEach(link => {
            const label = link.querySelector('.sidebar-label');
            if (label && !link.hasAttribute('aria-label')) {
                link.setAttribute('aria-label', label.textContent.trim());
            }
            function show() {
                hide();
                if (window.innerWidth < 768 || sidebar.classList.contains('is-expanded')) return;
                const currentLabel = link.querySelector('.sidebar-label');
                const text = (currentLabel && currentLabel.textContent.trim())
                    || link.getAttribute('aria-label') || link.title;
                if (!text) return;
                const rect = link.getBoundingClientRect();
                if (rect.bottom <= 0 || rect.top >= window.innerHeight) return;
                tooltip.textContent = text;
                tooltip.hidden = false;
                tooltip.style.left = Math.max(8, Math.min(rect.right + 10,
                    window.innerWidth - tooltip.offsetWidth - 8)) + 'px';
                tooltip.style.top = Math.max(8, Math.min(rect.top + (rect.height - tooltip.offsetHeight) / 2,
                    window.innerHeight - tooltip.offsetHeight - 8)) + 'px';
                activeLink = link;
                const describedBy = link.getAttribute('aria-describedby');
                link.setAttribute('aria-describedby', [describedBy, tooltip.id].filter(Boolean).join(' '));
            }
            link.addEventListener('mouseenter', show);
            link.addEventListener('focus', show);
            link.addEventListener('mouseleave', hide);
            link.addEventListener('blur', hide);
            link.addEventListener('click', hide);
        });
        sidebar.addEventListener('scroll', hide, true);
        window.addEventListener('resize', hide);
        document.addEventListener('keydown', function(event) {
            if (event.key === 'Escape') hide();
        });
    }

    function initSidebar() {
        const closeBtn = document.getElementById('sidebarClose');
        const sidebar = document.getElementById('adminSidebar');

        if (!sidebar) {
            return;
        }

        initSidebarTooltips(sidebar);

        const toggleBtn = document.getElementById('sidebarToggle');
        const desktopToggleBtn = document.getElementById('desktopSidebarToggle');
        const desktopToggleTitle = desktopToggleBtn && desktopToggleBtn.title;
        const desktopToggleLabel = desktopToggleBtn && desktopToggleBtn.querySelector('.sidebar-label');
        const desktopToggleText = desktopToggleLabel && desktopToggleLabel.textContent;

        function openSidebar() {
            document.body.classList.add('sidebar-open');
            localStorage.setItem('gadnetSidebarOpen', 'true');
            if (toggleBtn) {
                toggleBtn.setAttribute('aria-expanded', 'true');
            }

            if (window.innerWidth < 768) {
                FocusTrap.activate(sidebar);
            }
        }

        function closeSidebar() {
            document.body.classList.remove('sidebar-open');
            localStorage.setItem('gadnetSidebarOpen', 'false');
            if (toggleBtn) {
                toggleBtn.setAttribute('aria-expanded', 'false');
            }

            FocusTrap.deactivate();
        }

        if (closeBtn) {
            closeBtn.addEventListener('click', function() {
                closeSidebar();
            });
        }

        if (toggleBtn) {
            toggleBtn.addEventListener('click', function() {
                if (document.body.classList.contains('sidebar-open')) {
                    closeSidebar();
                } else {
                    openSidebar();
                }
            });
        }

        document.addEventListener('click', function(e) {
            if (window.innerWidth < 768 &&
                document.body.classList.contains('sidebar-open') &&
                sidebar && !sidebar.contains(e.target)) {
                
                if (!e.target.closest('.mobile-menu-toggle')) {
                    closeSidebar();
                }
            }
        });

        document.addEventListener('click', function(e) {
            if (window.innerWidth >= 768 &&
                sidebar && sidebar.classList.contains('is-expanded') &&
                !sidebar.contains(e.target)) {
                
                sidebar.classList.remove('is-expanded');
                sidebar.removeAttribute('aria-expanded');
                localStorage.setItem('gadnetDesktopSidebarExpanded', 'false');
            }
        });

        document.addEventListener('keydown', function(e) {
            if (e.key === 'Escape' && document.body.classList.contains('sidebar-open') && window.innerWidth < 768) {
                closeSidebar();
            }
        });

        function handleResize() {
            if (desktopToggleBtn) {
                const label = window.innerWidth < 768 && closeBtn
                    ? closeBtn.getAttribute('aria-label') : desktopToggleTitle;
                desktopToggleBtn.title = label;
                desktopToggleBtn.setAttribute('aria-label', label);
                if (desktopToggleLabel) {
                    desktopToggleLabel.textContent = window.innerWidth < 768
                        ? label : desktopToggleText;
                }
            }
            if (window.innerWidth >= 768) {
                if (localStorage.getItem('gadnetSidebarOpen') === 'false') {
                    document.body.classList.remove('sidebar-open');
                } else {
                    document.body.classList.add('sidebar-open');
                }
                FocusTrap.deactivate();

                if (localStorage.getItem('gadnetDesktopSidebarExpanded') === 'true') {
                    sidebar.classList.add('is-expanded');
                    sidebar.setAttribute('aria-expanded', 'true');
                } else {
                    sidebar.classList.remove('is-expanded');
                    sidebar.removeAttribute('aria-expanded');
                }
            } else {
                if (localStorage.getItem('gadnetSidebarOpen') !== 'true') {
                    document.body.classList.remove('sidebar-open');
                }
                sidebar.classList.remove('is-expanded');
            }
        }
        
        window.addEventListener('resize', handleResize);

        handleResize();

        if (desktopToggleBtn) {
            desktopToggleBtn.addEventListener('click', function(e) {
                e.preventDefault();
                e.stopPropagation();
                if (window.innerWidth < 768) {
                    closeSidebar();
                    if (toggleBtn) {
                        toggleBtn.focus();
                    }
                    return;
                }
                if (sidebar.classList.contains('is-expanded')) {
                    sidebar.classList.remove('is-expanded');
                    sidebar.removeAttribute('aria-expanded');
                    localStorage.setItem('gadnetDesktopSidebarExpanded', 'false');
                } else {
                    sidebar.classList.add('is-expanded');
                    sidebar.setAttribute('aria-expanded', 'true');
                    localStorage.setItem('gadnetDesktopSidebarExpanded', 'true');
                }
            });
        }

        requestAnimationFrame(centerActiveNavLink);
    }

    window.GadnetSidebar = window.GadnetSidebar || {};
    window.GadnetSidebar.centerActiveLink = centerActiveNavLink;
    window.GadnetSidebar.initTooltips = initSidebarTooltips;

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initSidebar);
    } else {
        initSidebar();
    }
})();
