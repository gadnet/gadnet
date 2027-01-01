'use strict';

(() => {
    const dashboard = document.getElementById('dashboard');
    const switcher = dashboard?.querySelector('.local-view-switcher');
    if (!switcher) return;

    const requested = new URLSearchParams(location.search).get('view');
    const view = ['home', 'security', 'devices'].includes(requested) ? requested : '';
    switcher.querySelector(`[data-dashboard-view="${view}"]`).setAttribute('aria-current', 'page');
    if (!view) return;

    dashboard.dataset.layout = view;
    const section = id => document.getElementById(id).closest('section');
    const home = document.getElementById('gadnet-home');
    const columns = home.querySelector('.gn-columns');
    const primary = columns.querySelector('.gn-primary');
    const aside = columns.querySelector('.gn-aside');
    const members = section('gn-members-title');
    const devices = section('gn-devices-title');
    const protection = section('gn-protection-title');
    const rules = section('gn-rules-title');
    const signins = section('gn-signin-title');
    const events = section('gn-events-title');
    const priority = dashboard.querySelector('.local-priority');

    if (view === 'home') {
        columns.after(rules);
        return;
    }

    const supporting = document.createElement('div');
    const mainContent = document.createElement('div');
    const sideContent = document.createElement('div');
    supporting.className = 'gn-columns local-view-secondary';
    mainContent.className = 'gn-primary';
    sideContent.className = 'gn-aside';
    supporting.append(mainContent, sideContent);
    columns.after(home.querySelector('.gn-summary'), supporting);

    if (view === 'security') {
        columns.prepend(priority);
        primary.prepend(protection);
        mainContent.append(members, devices);
        sideContent.append(rules);
        return;
    }

    columns.prepend(priority);
    const filters = devices.querySelector('.gn-filters');
    filters.prepend(filters.querySelector('.gn-search'));
    const labels = document.getElementById('local-device-list-labels');
    devices.querySelector('#gn-filter-state').after(labels.content.cloneNode(true));
    aside.prepend(members);
    mainContent.append(protection);
    sideContent.append(rules, events);
    aside.append(signins);
})();
