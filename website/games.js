/* ==========================================================================
   Session Sniffer Supported Games & Software Explorer (index.html)
   - Dual-row online game jackets marquee, Wiki table & cover gallery
   - Search, P2P architecture & platform filtering, sorting & detail modal
   ========================================================================== */

(function initSessionSnifferGames() {
    'use strict';

    var Core = window.SSCore;
    if (!Core || !document.getElementById('games-explorer')) {
        return;
    }

    var tSite = Core.tSite;
    var tApp = Core.tApp;
    var createIconSvg = Core.createIconSvg;
    var setRichTooltip = Core.setRichTooltip;
    var hideRichTooltip = Core.hideRichTooltip;

    /* ----------------------------------------------------------------------
       5B. Supported Games & Software Showcase (Online Jackets + Wiki Table)
       ---------------------------------------------------------------------- */

    var COVERS_DIR = 'assets/covers/';
    var COVER_VERSIONS = (window.SESSION_SNIFFER_DATA && window.SESSION_SNIFFER_DATA.coverVersions) || {};

    function resolveCoverUrl(path) {
        if (!path || path.indexOf(COVERS_DIR) !== 0) {
            return path;
        }
        var fileName = path.slice(COVERS_DIR.length);
        var ver = COVER_VERSIONS[fileName];
        return ver ? path + '?v=' + encodeURIComponent(ver) : path;
    }

    var SUPPORTED_CATALOG = [
        /* ---- 56 Officially Tested Video Games (from GitHub Wiki) ---- */
        {
            id: 'borderlands-2',
            series: 'borderlands',
            year: 2012,
            category: 'game',
            name: 'Borderlands 2',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'borderlands-2.webp',
        },
        {
            id: 'borderlands-3',
            series: 'borderlands',
            year: 2019,
            category: 'game',
            name: 'Borderlands 3',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'borderlands-3.webp',
        },
        {
            id: 'borderlands-4',
            series: 'borderlands',
            year: 2025,
            category: 'game',
            name: 'Borderlands 4',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'borderlands-4.webp',
            showcaseRank: 11,
        },
        {
            id: 'borderlands-tps',
            series: 'borderlands',
            year: 2014,
            category: 'game',
            name: 'Borderlands: The Pre-Sequel',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'borderlands-tps.webp',
        },
        {
            id: 'cod-aw',
            series: 'call-of-duty',
            year: 2014,
            category: 'game',
            name: 'Call of Duty®: Advanced Warfare',
            platforms: ['PC', 'PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-aw.webp',
        },
        {
            id: 'cod-bo',
            series: 'call-of-duty',
            year: 2010,
            category: 'game',
            name: 'Call of Duty®: Black Ops',
            platforms: ['PC', 'PS3'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_cod_bo',
            cover: COVERS_DIR + 'cod-bo.webp',
            showcaseRank: 18,
        },
        {
            id: 'cod-bocw',
            series: 'call-of-duty',
            year: 2020,
            category: 'game',
            name: 'Call of Duty®: Black Ops Cold War',
            platforms: ['PC'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_cod_bocw',
            cover: COVERS_DIR + 'cod-bocw.webp',
            showcaseRank: 17,
        },
        {
            id: 'cod-bo2',
            series: 'call-of-duty',
            year: 2012,
            category: 'game',
            name: 'Call of Duty®: Black Ops II',
            platforms: ['PC', 'PS3'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_cod_bo2',
            cover: COVERS_DIR + 'cod-bo2.webp',
            showcaseRank: 6,
        },
        {
            id: 'cod-bo3',
            series: 'call-of-duty',
            year: 2015,
            category: 'game',
            name: 'Call of Duty®: Black Ops III',
            platforms: ['PC', 'PS5', 'PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-bo3.webp',
            showcaseRank: 5,
        },
        {
            id: 'cod-ghosts',
            series: 'call-of-duty',
            year: 2013,
            category: 'game',
            name: 'Call of Duty®: Ghosts',
            platforms: ['PC', 'PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-ghosts.webp',
        },
        {
            id: 'cod-iw',
            series: 'call-of-duty',
            year: 2016,
            category: 'game',
            name: 'Call of Duty®: Infinite Warfare',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-iw.webp',
        },
        {
            id: 'cod-mw2-2009',
            series: 'call-of-duty',
            year: 2009,
            category: 'game',
            name: 'Call of Duty®: Modern Warfare® 2 (2009)',
            platforms: ['PC', 'PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-mw2-2009.webp',
            showcaseRank: 7,
        },
        {
            id: 'cod-mw3-2011',
            series: 'call-of-duty',
            year: 2011,
            category: 'game',
            name: 'Call of Duty®: Modern Warfare® 3 (2011)',
            platforms: ['PC', 'PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-mw3-2011.webp',
        },
        {
            id: 'cod-vanguard',
            series: 'call-of-duty',
            year: 2021,
            category: 'game',
            name: 'Call of Duty®: Vanguard',
            platforms: ['PC'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_cod_vanguard',
            cover: COVERS_DIR + 'cod-vanguard.webp',
        },
        {
            id: 'cod-wwii',
            series: 'call-of-duty',
            year: 2017,
            category: 'game',
            name: 'Call of Duty®: WWII',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'cod-wwii.webp',
        },
        {
            id: 'deep-rock-galactic',
            category: 'game',
            name: 'Deep Rock Galactic',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            noteKey: 'games.note_drg',
            cover: COVERS_DIR + 'deep-rock-galactic.webp',
            showcaseRank: 12,
        },
        {
            id: 'destiny',
            category: 'game',
            name: 'Destiny',
            platforms: ['PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'destiny.webp',
            showcaseRank: 23,
        },
        {
            id: 'dragon-ball-fighterz',
            category: 'game',
            name: 'DRAGON BALL FighterZ',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'dragon-ball-fighterz.webp',
            showcaseRank: 19,
        },
        {
            id: 'dying-light',
            series: 'dying-light',
            year: 2015,
            category: 'game',
            name: 'Dying Light',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'dying-light.webp',
        },
        {
            id: 'dying-light-2',
            series: 'dying-light',
            year: 2022,
            category: 'game',
            name: 'Dying Light 2',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'dying-light-2.webp',
            showcaseRank: 13,
        },
        {
            id: 'elden-ring',
            series: 'elden-ring',
            year: 2022,
            category: 'game',
            name: 'ELDEN RING',
            platforms: ['PS4'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'elden-ring.webp',
            showcaseRank: 3,
        },
        {
            id: 'elden-ring-nightreign',
            series: 'elden-ring',
            year: 2025,
            category: 'game',
            name: 'ELDEN RING NIGHTREIGN',
            platforms: ['PC', 'PS4'],
            p2p: 'full',
            resolver: 'no',
            noteKey: 'games.note_nightreign',
            cover: COVERS_DIR + 'elden-ring-nightreign.webp',
            showcaseRank: 4,
        },
        {
            id: 'generation-zero',
            category: 'game',
            name: 'Generation Zero®',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'generation-zero.webp',
        },
        {
            id: 'green-hell',
            category: 'game',
            name: 'Green Hell',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'green-hell.webp',
        },
        {
            id: 'gta-iv',
            series: 'gta',
            year: 2008,
            category: 'game',
            name: 'Grand Theft Auto IV',
            platforms: ['PS3'],
            p2p: 'verified',
            resolver: 'ps3',
            cover: COVERS_DIR + 'gta-iv.webp',
            showcaseRank: 24,
        },
        {
            id: 'gta-online',
            series: 'gta',
            year: 2013,
            category: 'game',
            name: 'Grand Theft Auto Online',
            platforms: ['PC', 'Xbox Series X|S', 'Xbox One', 'PS5', 'PS4'],
            p2p: 'verified',
            resolver: 'plugins',
            toolkit: 'GTA V',
            noteKey: 'games.note_gtao',
            cover: COVERS_DIR + 'gta-online.webp',
            showcaseRank: 1,
        },
        {
            id: 'gta-vi-online',
            series: 'gta',
            year: 2026,
            category: 'game',
            name: 'Grand Theft Auto VI Online',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'gta-vi-online.webp',
        },
        {
            id: 'minecraft-bedrock',
            series: 'minecraft',
            year: 2017,
            category: 'game',
            name: 'Minecraft: Bedrock Edition',
            platforms: ['PC', 'PS4'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_mc_bedrock',
            cover: COVERS_DIR + 'minecraft-bedrock.webp',
            showcaseRank: 8,
        },
        {
            id: 'minecraft-ps3',
            series: 'minecraft',
            year: 2014,
            category: 'game',
            name: 'Minecraft: PlayStation®3 Edition',
            platforms: ['PS3'],
            p2p: 'full',
            resolver: 'ps3',
            cover: COVERS_DIR + 'minecraft-ps3.webp',
            showcaseRank: 25,
        },
        {
            id: 'monopoly-madness',
            series: 'monopoly',
            year: 2021,
            category: 'game',
            name: 'Monopoly Madness',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            noteKey: 'games.note_monopoly_madness',
            cover: COVERS_DIR + 'monopoly-madness.webp',
        },
        {
            id: 'monster-hunter-world',
            category: 'game',
            name: 'Monster Hunter: World',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'monster-hunter-world.webp',
            showcaseRank: 9,
        },
        {
            id: 'mortal-kombat-11',
            series: 'mortal-kombat',
            year: 2019,
            category: 'game',
            name: 'Mortal Kombat 11',
            platforms: ['PC', 'PS4'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'mortal-kombat-11.webp',
            showcaseRank: 16,
        },
        {
            id: 'mortal-kombat-x',
            series: 'mortal-kombat',
            year: 2015,
            category: 'game',
            name: 'Mortal Kombat X',
            platforms: ['PC', 'PS4'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'mortal-kombat-x.webp',
        },
        {
            id: 'naruto-storm-4',
            series: 'naruto-storm',
            year: 2016,
            category: 'game',
            name: 'NARUTO SHIPPUDEN: Ultimate Ninja STORM 4',
            platforms: ['PS4'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'naruto-storm-4.webp',
        },
        {
            id: 'naruto-storm-revolution',
            series: 'naruto-storm',
            year: 2014,
            category: 'game',
            name: 'NARUTO SHIPPUDEN: Ultimate Ninja STORM Revolution',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'naruto-storm-revolution.webp',
        },
        {
            id: 'nfs-most-wanted',
            category: 'game',
            name: 'Need for Speed™ Most Wanted',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'nfs-most-wanted.webp',
        },
        {
            id: 'new-monopoly',
            series: 'monopoly',
            year: 2024,
            category: 'game',
            name: 'NEW MONOPOLY®',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'new-monopoly.webp',
        },
        {
            id: 'payday-2',
            category: 'game',
            name: 'Payday 2',
            platforms: ['PC', 'PS3'],
            p2p: 'full',
            resolver: 'ps3',
            noteKey: 'games.note_payday2',
            cover: COVERS_DIR + 'payday-2.webp',
            showcaseRank: 20,
        },
        {
            id: 'ready-or-not',
            category: 'game',
            name: 'Ready or Not',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'ready-or-not.webp',
            showcaseRank: 10,
        },
        {
            id: 'red-dead-online',
            series: 'red-dead',
            year: 2018,
            category: 'game',
            name: 'Red Dead Online',
            platforms: ['PC', 'Xbox Series X|S', 'Xbox One', 'PS5', 'PS4'],
            p2p: 'verified',
            resolver: 'no',
            toolkit: 'RDR2',
            cover: COVERS_DIR + 'red-dead-online.webp',
            showcaseRank: 2,
        },
        {
            id: 'red-dead-redemption',
            series: 'red-dead',
            year: 2010,
            category: 'game',
            name: 'Red Dead Redemption',
            platforms: ['PS3'],
            p2p: 'verified',
            resolver: 'ps3',
            cover: COVERS_DIR + 'red-dead-redemption.webp',
            showcaseRank: 26,
        },
        {
            id: 'risk-of-rain-2',
            category: 'game',
            name: 'Risk of Rain 2',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'risk-of-rain-2.webp',
            showcaseRank: 15,
        },
        {
            id: 'skate-3',
            category: 'game',
            name: 'Skate 3',
            platforms: ['PS3'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'skate-3.webp',
            showcaseRank: 22,
        },
        {
            id: 'sniper-elite-3',
            category: 'game',
            name: 'Sniper Elite 3',
            platforms: ['PS3'],
            p2p: 'host',
            resolver: 'ps3',
            noteKey: 'games.note_sniper_elite3',
            cover: COVERS_DIR + 'sniper-elite-3.webp',
        },
        {
            id: 'sons-of-the-forest',
            category: 'game',
            name: 'Sons Of The Forest',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'sons-of-the-forest.webp',
            showcaseRank: 14,
        },
        {
            id: 'sf-30th',
            series: 'street-fighter',
            year: 2018,
            category: 'game',
            name: 'Street Fighter 30th Anniversary Collection',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'sf-30th.webp',
        },
        {
            id: 'tekken-7',
            category: 'game',
            name: 'TEKKEN 7',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'tekken-7.webp',
            showcaseRank: 21,
        },
        {
            id: 'the-division-2',
            category: 'game',
            name: 'The Division 2',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'the-division-2.webp',
            showcaseRank: 27,
        },
        {
            id: 'thehunter-cotw',
            series: 'thehunter',
            year: 2017,
            category: 'game',
            name: 'theHunter Call of the Wild™',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'thehunter-cotw.webp',
        },
        {
            id: 'thehunter-classic',
            series: 'thehunter',
            year: 2015,
            category: 'game',
            name: 'theHunter Classic',
            platforms: ['PC'],
            p2p: 'host',
            resolver: 'no',
            cover: COVERS_DIR + 'thehunter-classic.webp',
        },
        {
            id: 'ghost-recon-breakpoint',
            series: 'ghost-recon',
            year: 2019,
            category: 'game',
            name: "Tom Clancy's Ghost Recon® Breakpoint",
            platforms: ['PC'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_gr_breakpoint',
            cover: COVERS_DIR + 'ghost-recon-breakpoint.webp',
        },
        {
            id: 'ghost-recon-wildlands',
            series: 'ghost-recon',
            year: 2017,
            category: 'game',
            name: "Tom Clancy's Ghost Recon® Wildlands",
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'ghost-recon-wildlands.webp',
        },
        {
            id: 'ultra-sf-iv',
            series: 'street-fighter',
            year: 2014,
            category: 'game',
            name: 'Ultra Street Fighter IV',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            cover: COVERS_DIR + 'ultra-sf-iv.webp',
        },
        {
            id: 'uno',
            category: 'game',
            name: 'UNO',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'uno.webp',
        },
        {
            id: 'warframe',
            category: 'game',
            name: 'Warframe',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'warframe.webp',
            showcaseRank: 28,
        },
        {
            id: 'watch-dogs-2',
            category: 'game',
            name: 'Watch Dogs® 2',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            cover: COVERS_DIR + 'watch-dogs-2.webp',
        },

        /* ---- 14 Officially Tested Softwares (from GitHub Wiki) ---- */
        {
            id: 'sw-torrents',
            category: 'software',
            name: 'Any torrenting softwares',
            nameKey: 'games.sw_torrents',
            platforms: ['Any'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#7c3aed',
            brandB: '#2e1065',
            logo: COVERS_DIR + 'sw-torrents.svg',
            shortLabel: 'P2P TORRENT',
        },
        {
            id: 'sw-anydesk',
            category: 'software',
            name: 'AnyDesk',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#ef443b',
            brandB: '#7f1d1d',
            logo: COVERS_DIR + 'sw-anydesk.svg',
            shortLabel: 'AnyDesk',
        },
        {
            id: 'sw-azar',
            category: 'software',
            name: 'Azar',
            platforms: ['Android', 'iOS'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#00d98b',
            brandB: '#065f46',
            logo: COVERS_DIR + 'sw-azar.webp',
            logoFullbleed: true,
            shortLabel: 'Azar',
        },
        {
            id: 'sw-chatspin',
            category: 'software',
            name: 'Chatspin',
            platforms: ['Android', 'iOS'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#f59e0b',
            brandB: '#92400e',
            logo: COVERS_DIR + 'sw-chatspin.webp',
            logoFullbleed: true,
            shortLabel: 'Chatspin',
        },
        {
            id: 'sw-instagram',
            category: 'software',
            name: 'Instagram',
            platforms: ['Android', 'iOS'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_social_call',
            brandA: '#e1306c',
            brandB: '#5851db',
            logo: COVERS_DIR + 'sw-instagram.svg',
            shortLabel: 'Instagram',
        },
        {
            id: 'sw-messenger',
            category: 'software',
            name: 'Messenger',
            platforms: ['Android', 'iOS', 'PC (Microsoft Store)'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#00b2ff',
            brandB: '#6d28d9',
            logo: COVERS_DIR + 'sw-messenger.svg',
            shortLabel: 'Messenger',
        },
        {
            id: 'sw-phone-link',
            category: 'software',
            name: 'Microsoft Phone Link',
            platforms: ['PC'],
            p2p: 'full',
            resolver: 'no',
            brandA: '#1b9de2',
            brandB: '#0c3b6e',
            logo: COVERS_DIR + 'sw-phone-link.svg',
            logoLightBg: true,
            shortLabel: 'Phone Link',
        },
        {
            id: 'sw-ometv',
            category: 'software',
            name: 'OmeTV',
            platforms: ['Android', 'iOS'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#ea580c',
            brandB: '#166534',
            logo: COVERS_DIR + 'sw-ometv.webp',
            logoFullbleed: true,
            shortLabel: 'OmeTV',
        },
        {
            id: 'sw-parsec',
            category: 'software',
            name: 'Parsec',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#e11d48',
            brandB: '#1d4ed8',
            logo: COVERS_DIR + 'sw-parsec.webp',
            logoLightBg: true,
            shortLabel: 'Parsec',
        },
        {
            id: 'sw-rustdesk',
            category: 'software',
            name: 'RustDesk',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#2563eb',
            brandB: '#1e1b4b',
            logo: COVERS_DIR + 'sw-rustdesk.svg',
            shortLabel: 'RustDesk',
        },
        {
            id: 'sw-snapchat',
            category: 'software',
            name: 'Snapchat',
            platforms: ['Android', 'iOS'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_social_call',
            brandA: '#eab308',
            brandB: '#854d0e',
            logo: COVERS_DIR + 'sw-snapchat.svg',
            logoLightBg: true,
            shortLabel: 'Snapchat',
        },
        {
            id: 'sw-teamviewer',
            category: 'software',
            name: 'TeamViewer',
            platforms: ['PC'],
            p2p: 'verified',
            resolver: 'no',
            brandA: '#0284c7',
            brandB: '#0c4a6e',
            logo: COVERS_DIR + 'sw-teamviewer.svg',
            shortLabel: 'TeamViewer',
        },
        {
            id: 'sw-whatsapp',
            category: 'software',
            name: 'WhatsApp',
            platforms: ['PC'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_whatsapp',
            brandA: '#22c55e',
            brandB: '#14532d',
            logo: COVERS_DIR + 'sw-whatsapp.svg',
            shortLabel: 'WhatsApp',
        },
        {
            id: 'playstation-party-chat',
            category: 'software',
            name: 'PlayStation Party Chat',
            platforms: ['PS5', 'PS4'],
            p2p: 'partial',
            resolver: 'no',
            noteKey: 'games.note_ps_party',
            brandA: '#0070d1',
            brandB: '#002c77',
            logo: COVERS_DIR + 'playstation-party-chat.svg',
            shortLabel: 'PARTY CHAT',
        },
    ];

    var GAMES_ONLY_LIST = SUPPORTED_CATALOG.filter(function isGameItem(item) {
        return item.category === 'game';
    });
    var SOFTWARE_ONLY_LIST = SUPPORTED_CATALOG.filter(function isSoftwareItem(item) {
        return item.category === 'software';
    });

    var P2P_META = {
        full: {
            labelKey: 'games.p2p_full',
            descKey: 'games.p2p_full_desc',
            icon: 'network',
            order: 0,
        },
        host: {
            labelKey: 'games.p2p_host',
            descKey: 'games.p2p_host_desc',
            icon: 'crown',
            order: 1,
        },
        partial: {
            labelKey: 'games.p2p_partial',
            descKey: 'games.p2p_partial_desc',
            icon: 'radio-tower',
            order: 2,
        },
        verified: {
            labelKey: 'games.p2p_verified',
            descKey: 'games.p2p_verified_desc',
            icon: 'check',
            order: 3,
        },
    };

    var PLATFORM_FILTERS = [
        { key: 'all', labelKey: 'games.filter_platform_all', cats: ['game', 'software', 'all'] },
        { key: 'PC', label: 'PC', cats: ['game', 'software', 'all'] },
        { key: 'PS5', label: 'PS5', cats: ['game', 'all'] },
        { key: 'PS4', label: 'PS4', cats: ['game', 'all'] },
        { key: 'PS3', label: 'PS3', cats: ['game', 'all'] },
        { key: 'Xbox', label: 'Xbox', cats: ['game', 'all'] },
        { key: 'Android', label: 'Android', cats: ['software', 'all'] },
        { key: 'iOS', label: 'iOS', cats: ['software', 'all'] },
    ];

    var INITIAL_COVERS_LIMIT = 18;

    var gamesState = {
        category: 'game',
        view: 'table',
        p2pFilter: 'all',
        platformFilter: 'all',
        legendOpen: false,
        searchQuery: '',
        sortField: 'name',
        sortDir: 'asc',
        gridExpanded: false,
        modalOpen: false,
        modalList: [],
        modalIndex: 0,
        lastFocusedBeforeModal: null,
    };

    var marqueeState = {
        shell: null,
        viewport: null,
        rows: [
            { el: null, itemCount: 0, loopWidth: 0, offset: 0, durationSec: 105, dir: 1 },
            { el: null, itemCount: 0, loopWidth: 0, offset: 0, durationSec: 115, dir: -1 },
        ],
        rafId: 0,
        wakeTimerId: 0,
        lastFrameTime: 0,
        autoFactor: 1,
        wheelPending: 0,
        inertiaVel: 0,
        isHovered: false,
        isFocused: false,
        isPointerDown: false,
        isVisible: true,
        reducedMotion: false,
        autoResumeAt: 0,
        pausedUi: false,
        suppressClickUntil: 0,
        drag: {
            active: false,
            pointerId: null,
            pointerType: '',
            startX: 0,
            startY: 0,
            lastX: 0,
            axisLocked: null,
            hasDragged: false,
            captured: false,
            samples: [],
        },
    };

    function getCatalogItemName(item) {
        return item.nameKey ? tSite(item.nameKey) : item.name;
    }

    function getCatalogItemNote(item) {
        return item.noteKey ? tSite(item.noteKey) : '';
    }

    function platformMatchesFilter(platforms, filterKey) {
        if (filterKey === 'all') {
            return true;
        }
        return platforms.some(function checkPlat(p) {
            if (p === 'Any') {
                return true;
            }
            if (filterKey === 'PC') {
                return p === 'PC' || p.indexOf('PC ') === 0;
            }
            if (filterKey === 'Xbox') {
                return p.indexOf('Xbox') !== -1;
            }
            return p === filterKey;
        });
    }

    function getPlatformChipClass(platform) {
        if (platform === 'Any') {
            return 'platform-chip--any';
        }
        if (platform.indexOf('PS') === 0) {
            return 'platform-chip--ps';
        }
        if (platform.indexOf('Xbox') === 0) {
            return 'platform-chip--xbox';
        }
        if (platform === 'Android') {
            return 'platform-chip--android';
        }
        if (platform === 'iOS') {
            return 'platform-chip--ios';
        }
        return 'platform-chip--pc';
    }

    function formatPlatformLabel(platform) {
        return platform === 'Any' ? tSite('games.platform_any') : platform;
    }

    function pickCategoryKey(category, gameKey, softwareKey, allKey) {
        if (category === 'software') {
            return softwareKey;
        }
        if (category === 'game') {
            return gameKey;
        }
        return allKey;
    }

    function getPlatformTipInfo(platform, category) {
        if (platform === 'Any') {
            return {
                title: tSite('games.platform_any'),
                body: tSite('games.tip_plat_any'),
                variant: 'partial',
            };
        }
        if (platform === 'PC' || platform.indexOf('PC ') === 0) {
            return {
                title: platform,
                body: tSite(pickCategoryKey(
                    category,
                    'games.tip_plat_pc_game',
                    'games.tip_plat_pc_software',
                    'games.tip_plat_pc'
                )),
                variant: 'neutral',
            };
        }
        if (platform === 'Android' || platform === 'iOS') {
            return {
                title: platform,
                body: tSite('games.tip_plat_mobile'),
                variant: 'full',
            };
        }
        return {
            title: platform,
            body: tSite('games.tip_plat_console'),
            variant: 'partial',
        };
    }


    function buildBrandedPosterArt(item) {
        var wrap = document.createElement('div');
        wrap.className = 'jacket-poster-art';
        var brandA = item.brandA || '#3b82f6';
        var brandB = item.brandB || '#1e293b';
        wrap.style.setProperty('--brand-a', brandA);
        wrap.style.setProperty('--brand-b', brandB);

        var emblem = document.createElement('div');
        emblem.className = 'jacket-poster-emblem'
            + (item.logoFullbleed ? ' jacket-poster-emblem--fullbleed' : '')
            + (item.logoLightBg ? ' jacket-poster-emblem--light-bg' : '');

        if (item.logo) {
            var logoImg = document.createElement('img');
            logoImg.alt = getCatalogItemName(item);
            logoImg.loading = 'lazy';
            logoImg.decoding = 'async';
            logoImg.draggable = false;
            logoImg.src = resolveCoverUrl(item.logo);
            logoImg.addEventListener('error', function onLogoFallback() {
                emblem.innerHTML = '';
                emblem.appendChild(createIconSvg(item.category === 'software' ? 'monitor-smartphone' : 'gamepad-2', 'icon-sm'));
            });
            emblem.appendChild(logoImg);
        } else {
            emblem.appendChild(createIconSvg(item.category === 'software' ? 'monitor-smartphone' : 'gamepad-2', 'icon-sm'));
        }

        var label = document.createElement('span');
        label.className = 'jacket-poster-label';
        label.textContent = item.shortLabel || getCatalogItemName(item);

        wrap.appendChild(emblem);
        wrap.appendChild(label);
        return wrap;
    }

    function attachCoverArtwork(container, item) {
        if (!item.cover) {
            container.appendChild(buildBrandedPosterArt(item));
            return;
        }
        var img = document.createElement('img');
        img.alt = getCatalogItemName(item);
        img.loading = 'lazy';
        img.decoding = 'async';
        img.draggable = false;
        img.src = resolveCoverUrl(item.cover);
        img.addEventListener('error', function onCoverErr() {
            if (img.parentNode === container) {
                container.replaceChild(buildBrandedPosterArt(item), img);
            }
        });
        container.appendChild(img);
    }

    function getP2pDescKey(p2pKey, category) {
        if (p2pKey === 'full') {
            return pickCategoryKey(category, 'games.p2p_full_desc', 'games.p2p_full_software_desc', 'games.p2p_full_desc');
        }
        if (p2pKey === 'host') {
            return pickCategoryKey(category, 'games.p2p_host_desc', 'games.p2p_host_software_desc', 'games.p2p_host_desc');
        }
        if (p2pKey === 'partial') {
            return pickCategoryKey(category, 'games.p2p_partial_game_desc', 'games.p2p_partial_software_desc', 'games.p2p_partial_desc');
        }
        return (P2P_META[p2pKey] || P2P_META.verified).descKey;
    }

    function createP2pBadge(p2pKey, category, skipTooltip) {
        var meta = P2P_META[p2pKey] || P2P_META.verified;
        var span = document.createElement('span');
        span.className = 'p2p-badge p2p-badge--' + p2pKey;
        var label = tSite(meta.labelKey);
        if (!skipTooltip) {
            setRichTooltip(span, label, tSite(getP2pDescKey(p2pKey, category)), p2pKey);
        }
        span.appendChild(createIconSvg(meta.icon, 'icon-xs'));
        var txt = document.createElement('span');
        txt.textContent = label;
        span.appendChild(txt);
        return span;
    }

    function createPlatformChips(platforms, category) {
        var wrap = document.createElement('div');
        wrap.className = 'platform-chips';
        platforms.forEach(function addChip(p) {
            var chip = document.createElement('span');
            chip.className = 'platform-chip ' + getPlatformChipClass(p);
            chip.setAttribute('dir', 'ltr');
            chip.textContent = formatPlatformLabel(p);
            var tipInfo = getPlatformTipInfo(p, category);
            setRichTooltip(chip, tipInfo.title, tipInfo.body, tipInfo.variant);
            wrap.appendChild(chip);
        });
        return wrap;
    }

    function createResolverIndicator(item, interactive) {
        if (item.resolver === 'ps3') {
            var yesBadge = document.createElement('span');
            yesBadge.className = 'games-resolver-badge games-resolver-badge--ps3';
            var yesLabel = tSite('games.resolver_ps3');
            setRichTooltip(yesBadge, yesLabel, tSite('games.modal_resolver_ps3_desc'), 'full');
            yesBadge.appendChild(createIconSvg('check', 'icon-xs'));
            var yesTxt = document.createElement('span');
            yesTxt.textContent = yesLabel;
            yesBadge.appendChild(yesTxt);
            return yesBadge;
        }
        if (item.resolver === 'plugins') {
            var plugEl = document.createElement(interactive ? 'a' : 'span');
            plugEl.className = 'games-resolver-badge games-resolver-badge--plugins';
            var plugLabel = tSite('games.resolver_plugins');
            setRichTooltip(plugEl, plugLabel, tSite('games.modal_resolver_plugins_desc'), 'resolver');
            if (interactive) {
                plugEl.href = '#username-resolving';
                plugEl.addEventListener('click', function onJumpResolver(ev) {
                    ev.stopPropagation();
                });
            }
            plugEl.appendChild(createIconSvg('scan-eye', 'icon-xs'));
            var plugTxt = document.createElement('span');
            plugTxt.textContent = plugLabel;
            plugEl.appendChild(plugTxt);
            return plugEl;
        }
        var noSpan = document.createElement('span');
        noSpan.className = 'games-resolver-no';
        var noLabel = tSite('games.resolver_no');
        noSpan.textContent = noLabel;
        setRichTooltip(
            noSpan,
            tSite('games.col_resolver') + ' — ' + noLabel,
            tSite('games.modal_resolver_none_desc'),
            'verified'
        );
        return noSpan;
    }

    function getCategoryPool() {
        if (gamesState.category === 'game') {
            return GAMES_ONLY_LIST;
        }
        if (gamesState.category === 'software') {
            return SOFTWARE_ONLY_LIST;
        }
        return SUPPORTED_CATALOG;
    }

    function getFilteredCatalog() {
        var pool = getCategoryPool();
        var q = gamesState.searchQuery.trim().toLowerCase();

        var filtered = pool.filter(function matchEntry(item) {
            if (gamesState.p2pFilter === 'resolver') {
                if (item.resolver === 'no') {
                    return false;
                }
            } else if (gamesState.p2pFilter !== 'all' && item.p2p !== gamesState.p2pFilter) {
                return false;
            }

            if (!platformMatchesFilter(item.platforms, gamesState.platformFilter)) {
                return false;
            }

            if (!q) {
                return true;
            }

            var displayName = getCatalogItemName(item).toLowerCase();
            var rawName = item.name.toLowerCase();
            var noteText = getCatalogItemNote(item).toLowerCase();
            var p2pLabel = tSite((P2P_META[item.p2p] || P2P_META.verified).labelKey).toLowerCase();
            var platText = item.platforms.join(' ').toLowerCase();
            var toolkitText = item.toolkit ? item.toolkit.toLowerCase() : '';

            return (
                displayName.indexOf(q) !== -1
                || rawName.indexOf(q) !== -1
                || noteText.indexOf(q) !== -1
                || p2pLabel.indexOf(q) !== -1
                || platText.indexOf(q) !== -1
                || toolkitText.indexOf(q) !== -1
            );
        });

        var dir = gamesState.sortDir === 'desc' ? -1 : 1;
        return filtered.slice().sort(function sortEntries(a, b) {
            var field = gamesState.sortField;
            var cmp = 0;
            if (field === 'p2p') {
                cmp = ((P2P_META[a.p2p] || P2P_META.verified).order) - ((P2P_META[b.p2p] || P2P_META.verified).order);
            } else if (field === 'platforms') {
                cmp = b.platforms.length - a.platforms.length;
                if (cmp === 0) {
                    cmp = a.platforms.join(', ').localeCompare(b.platforms.join(', '));
                }
            } else if (field === 'resolver') {
                var rank = { ps3: 0, plugins: 1, no: 2 };
                cmp = (rank[a.resolver] !== undefined ? rank[a.resolver] : 2) - (rank[b.resolver] !== undefined ? rank[b.resolver] : 2);
            }
            if (cmp === 0) {
                cmp = getCatalogItemName(a).localeCompare(getCatalogItemName(b));
            }
            return cmp * dir;
        });
    }

    function buildMarqueeWall() {
        var row1 = document.getElementById('games-marquee-row-1');
        var row2 = document.getElementById('games-marquee-row-2');
        if (!row1 || !row2) {
            return;
        }

        /* Put iconic hits near the front while still showcasing all 56 tested games.
           Games of the same series stay adjacent; a series is ranked by its best-ranked member. */
        function getShowcaseRank(item) {
            return typeof item.showcaseRank === 'number' ? item.showcaseRank : 999;
        }
        function getSeriesKey(item) {
            return item.series || item.id;
        }
        var seriesRank = {};
        GAMES_ONLY_LIST.forEach(function rankSeries(item) {
            var key = getSeriesKey(item);
            seriesRank[key] = Math.min(seriesRank[key] === undefined ? 999 : seriesRank[key], getShowcaseRank(item));
        });
        var ordered = GAMES_ONLY_LIST.slice().sort(function sortShowcase(a, b) {
            var keyA = getSeriesKey(a);
            var keyB = getSeriesKey(b);
            if (keyA !== keyB) {
                if (seriesRank[keyA] !== seriesRank[keyB]) {
                    return seriesRank[keyA] - seriesRank[keyB];
                }
                return keyA.localeCompare(keyB);
            }
            if (typeof a.year === 'number' && typeof b.year === 'number' && a.year !== b.year) {
                return b.year - a.year;
            }
            var ra = getShowcaseRank(a);
            var rb = getShowcaseRank(b);
            if (ra !== rb) {
                return ra - rb;
            }
            return a.name.localeCompare(b.name);
        });

        /* Assign each whole series to the shorter row so franchise titles stay adjacent on the same track */
        var grouped = [];
        ordered.forEach(function collectSeriesGroup(item) {
            var key = getSeriesKey(item);
            var lastGroup = grouped.length > 0 ? grouped[grouped.length - 1] : null;
            if (lastGroup && lastGroup.key === key) {
                lastGroup.items.push(item);
            } else {
                grouped.push({ key: key, items: [item] });
            }
        });

        var firstHalf = [];
        var secondHalf = [];
        grouped.forEach(function splitSeriesRows(group) {
            var target = firstHalf.length <= secondHalf.length ? firstHalf : secondHalf;
            group.items.forEach(function pushMember(item) {
                target.push(item);
            });
        });

        function populateRow(trackEl, list) {
            trackEl.innerHTML = '';
            /* Duplicate sequence once for seamless 0% -> -50% infinite loop */
            var doubled = list.concat(list);
            doubled.forEach(function addTile(item, dupIdx) {
                var btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'marquee-jacket marquee-jacket--' + item.p2p;
                btn.setAttribute('data-marquee-id', item.id);
                btn.setAttribute('aria-label', getCatalogItemName(item));
                if (dupIdx >= list.length) {
                    btn.setAttribute('tabindex', '-1');
                    btn.setAttribute('aria-hidden', 'true');
                }

                attachCoverArtwork(btn, item);

                var dot = document.createElement('span');
                dot.className = 'marquee-jacket-dot marquee-jacket-dot--' + item.p2p;
                dot.setAttribute('aria-hidden', 'true');
                btn.appendChild(dot);

                if (item.toolkit) {
                    var tk = document.createElement('span');
                    tk.className = 'marquee-jacket-toolkit';
                    tk.setAttribute('aria-hidden', 'true');
                    tk.appendChild(createIconSvg('crown', 'icon-xs'));
                    btn.appendChild(tk);
                }

                var scrim = document.createElement('div');
                scrim.className = 'marquee-jacket-scrim';
                var nameSpan = document.createElement('span');
                nameSpan.className = 'marquee-jacket-name';
                nameSpan.textContent = getCatalogItemName(item);
                scrim.appendChild(nameSpan);
                btn.appendChild(scrim);

                btn.addEventListener('click', function onClickShowcase() {
                    openGameDetailModal(item, ordered);
                });

                trackEl.appendChild(btn);
            });
        }

        populateRow(row1, firstHalf);
        populateRow(row2, secondHalf);

        marqueeState.rows[0].el = row1;
        marqueeState.rows[0].itemCount = firstHalf.length;
        marqueeState.rows[1].el = row2;
        marqueeState.rows[1].itemCount = secondHalf.length;
    }

    function wrapMarqueeOffset(offset, loopWidth) {
        if (loopWidth <= 0) {
            return 0;
        }
        var mod = offset % loopWidth;
        return mod < 0 ? mod + loopWidth : mod;
    }

    function applyMarqueeRowTransform(row) {
        if (!row.el) {
            return;
        }
        row.el.style.transform = 'translate3d(' + (-row.offset).toFixed(2) + 'px, 0, 0)';
    }

    function measureMarqueeRows() {
        for (var i = 0; i < marqueeState.rows.length; i += 1) {
            var row = marqueeState.rows[i];
            if (!row.el || row.itemCount <= 0 || row.el.children.length <= row.itemCount) {
                continue;
            }
            var first = row.el.children[0];
            var dup = row.el.children[row.itemCount];
            var nextWidth = dup.offsetLeft - first.offsetLeft;
            if (nextWidth > 0 && nextWidth !== row.loopWidth) {
                if (row.loopWidth > 0) {
                    row.offset = wrapMarqueeOffset((row.offset / row.loopWidth) * nextWidth, nextWidth);
                } else {
                    row.offset = wrapMarqueeOffset(row.offset, nextWidth);
                }
                row.loopWidth = nextWidth;
                applyMarqueeRowTransform(row);
            }
        }
    }

    function shiftMarqueeManual(deltaPx) {
        if (!deltaPx) {
            return;
        }
        if (marqueeState.rows[0].loopWidth <= 0 || marqueeState.rows[1].loopWidth <= 0) {
            measureMarqueeRows();
        }
        for (var i = 0; i < marqueeState.rows.length; i += 1) {
            var row = marqueeState.rows[i];
            if (row.loopWidth > 0) {
                row.offset = wrapMarqueeOffset(row.offset + deltaPx, row.loopWidth);
                applyMarqueeRowTransform(row);
            }
        }
    }

    function syncMarqueePausedUi(isPaused) {
        if (marqueeState.pausedUi === isPaused) {
            return;
        }
        marqueeState.pausedUi = isPaused;
        if (marqueeState.shell) {
            marqueeState.shell.classList.toggle('is-paused', isPaused);
        }
    }

    function clearMarqueeWakeTimer() {
        if (marqueeState.wakeTimerId) {
            window.clearTimeout(marqueeState.wakeTimerId);
            marqueeState.wakeTimerId = 0;
        }
    }

    function scheduleMarqueeWake(delayMs) {
        clearMarqueeWakeTimer();
        if (delayMs > 0) {
            marqueeState.wakeTimerId = window.setTimeout(function onWakeMarquee() {
                marqueeState.wakeTimerId = 0;
                ensureMarqueeRunning();
            }, Math.ceil(delayMs) + 16);
        }
    }

    function stopMarqueeLoop() {
        if (marqueeState.rafId) {
            window.cancelAnimationFrame(marqueeState.rafId);
            marqueeState.rafId = 0;
        }
        marqueeState.lastFrameTime = 0;
    }

    function isElementFocusVisible(el) {
        if (!el || typeof el.matches !== 'function') {
            return false;
        }
        try {
            return el.matches(':focus-visible');
        } catch (_err) {
            return false;
        }
    }

    function stepMarquee(now) {
        marqueeState.rafId = 0;

        if (document.hidden || !marqueeState.isVisible) {
            marqueeState.lastFrameTime = 0;
            return;
        }

        var dt = marqueeState.lastFrameTime ? Math.min((now - marqueeState.lastFrameTime) / 1000, 0.05) : 0.016;
        marqueeState.lastFrameTime = now;

        var isUserMoving = (
            marqueeState.isPointerDown
            || Math.abs(marqueeState.wheelPending) > 0.4
            || Math.abs(marqueeState.inertiaVel) > 6
        );
        var hasHardPause = (
            marqueeState.reducedMotion
            || gamesState.modalOpen
            || marqueeState.isHovered
            || marqueeState.isFocused
            || marqueeState.isPointerDown
        );
        var wantAutoPause = hasHardPause || isUserMoving || now < marqueeState.autoResumeAt;

        syncMarqueePausedUi(wantAutoPause);

        var targetAuto = wantAutoPause ? 0 : 1;
        if (marqueeState.autoFactor !== targetAuto) {
            var blendRate = targetAuto === 0 ? 18 : 4.2;
            marqueeState.autoFactor += (targetAuto - marqueeState.autoFactor) * (1 - Math.exp(-blendRate * dt));
            if (Math.abs(targetAuto - marqueeState.autoFactor) < 0.004) {
                marqueeState.autoFactor = targetAuto;
            }
        }

        var manualDelta = 0;
        if (Math.abs(marqueeState.wheelPending) > 0.05) {
            var wheelStep = marqueeState.wheelPending * (1 - Math.exp(-15 * dt));
            marqueeState.wheelPending -= wheelStep;
            manualDelta += wheelStep;
        } else {
            marqueeState.wheelPending = 0;
        }

        if (!marqueeState.isPointerDown && Math.abs(marqueeState.inertiaVel) > 6) {
            manualDelta += marqueeState.inertiaVel * dt;
            marqueeState.inertiaVel *= Math.exp(-4.6 * dt);
            if (Math.abs(marqueeState.inertiaVel) > 25) {
                marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, now + 1100);
            }
        } else if (!marqueeState.isPointerDown) {
            marqueeState.inertiaVel = 0;
        }

        if (marqueeState.rows[0].loopWidth <= 0 || marqueeState.rows[1].loopWidth <= 0) {
            measureMarqueeRows();
        }

        for (var i = 0; i < marqueeState.rows.length; i += 1) {
            var row = marqueeState.rows[i];
            if (row.loopWidth <= 0) {
                continue;
            }
            var autoVel = (row.loopWidth / row.durationSec) * row.dir * marqueeState.autoFactor;
            var totalDelta = autoVel * dt + manualDelta;
            if (totalDelta !== 0) {
                row.offset = wrapMarqueeOffset(row.offset + totalDelta, row.loopWidth);
                applyMarqueeRowTransform(row);
            }
        }

        var needsNextFrame = (
            !wantAutoPause
            || marqueeState.autoFactor > 0
            || Math.abs(marqueeState.wheelPending) > 0.05
            || Math.abs(marqueeState.inertiaVel) > 6
        );
        if (needsNextFrame) {
            marqueeState.rafId = window.requestAnimationFrame(stepMarquee);
        } else {
            marqueeState.lastFrameTime = 0;
            if (!hasHardPause && now < marqueeState.autoResumeAt) {
                scheduleMarqueeWake(marqueeState.autoResumeAt - now);
            }
        }
    }

    function ensureMarqueeRunning() {
        clearMarqueeWakeTimer();
        if (!marqueeState.viewport || document.hidden || !marqueeState.isVisible) {
            return;
        }
        if (!marqueeState.rafId) {
            marqueeState.lastFrameTime = 0;
            marqueeState.rafId = window.requestAnimationFrame(stepMarquee);
        }
    }

    function onMarqueeModalToggle(isOpen) {
        if (isOpen) {
            marqueeState.isHovered = false;
            marqueeState.wheelPending = 0;
            marqueeState.inertiaVel = 0;
            syncMarqueePausedUi(true);
            ensureMarqueeRunning();
        } else {
            marqueeState.autoResumeAt = performance.now() + 900;
            ensureMarqueeRunning();
        }
    }

    function initInteractiveMarquee() {
        var shell = document.getElementById('games-marquee-shell');
        var viewport = document.getElementById('games-marquee-viewport');
        if (!shell || !viewport) {
            return;
        }
        marqueeState.shell = shell;
        marqueeState.viewport = viewport;

        var reducedMotionMq = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
        marqueeState.reducedMotion = !!(reducedMotionMq && reducedMotionMq.matches);
        if (marqueeState.reducedMotion) {
            marqueeState.autoFactor = 0;
            syncMarqueePausedUi(true);
        }
        if (reducedMotionMq) {
            var onReducedMotionChange = function onReducedMotionChange(ev) {
                marqueeState.reducedMotion = !!ev.matches;
                ensureMarqueeRunning();
            };
            if (typeof reducedMotionMq.addEventListener === 'function') {
                reducedMotionMq.addEventListener('change', onReducedMotionChange);
            } else if (typeof reducedMotionMq.addListener === 'function') {
                reducedMotionMq.addListener(onReducedMotionChange);
            }
        }

        measureMarqueeRows();

        if (typeof window.ResizeObserver === 'function') {
            var resizeObserver = new window.ResizeObserver(function onMarqueeResize() {
                measureMarqueeRows();
            });
            resizeObserver.observe(viewport);
        } else {
            window.addEventListener('resize', measureMarqueeRows);
        }

        if (typeof window.IntersectionObserver === 'function') {
            var io = new window.IntersectionObserver(function onMarqueeIntersect(entries) {
                if (!entries || !entries.length) {
                    return;
                }
                marqueeState.isVisible = entries[0].isIntersecting;
                if (marqueeState.isVisible) {
                    ensureMarqueeRunning();
                } else {
                    stopMarqueeLoop();
                    clearMarqueeWakeTimer();
                }
            }, { threshold: 0.01 });
            io.observe(viewport);
        }

        document.addEventListener('visibilitychange', function onDocVisChange() {
            if (document.hidden) {
                stopMarqueeLoop();
                clearMarqueeWakeTimer();
            } else {
                ensureMarqueeRunning();
            }
        });

        /* Auto-pause on desktop mouse hover; ignore emulated touch hover so touch always auto-resumes */
        viewport.addEventListener('pointerenter', function onMarqueePointerEnter(ev) {
            if (ev.pointerType !== 'mouse') {
                return;
            }
            marqueeState.isHovered = true;
            ensureMarqueeRunning();
        });

        viewport.addEventListener('pointerleave', function onMarqueePointerLeave(ev) {
            if (ev.pointerType !== 'mouse') {
                return;
            }
            marqueeState.isHovered = false;
            marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, performance.now() + 450);
            ensureMarqueeRunning();
        });

        /* Mouse wheel & trackpad horizontal/vertical scrolling with smooth kinetic easing */
        viewport.addEventListener('wheel', function onMarqueeWheel(ev) {
            if (ev.ctrlKey || ev.metaKey || gamesState.modalOpen) {
                return;
            }
            var dx = ev.deltaX || 0;
            var dy = ev.deltaY || 0;
            if (dx === 0 && dy === 0) {
                return;
            }
            var raw = Math.abs(dx) >= Math.abs(dy) ? dx : dy;
            var unit = 1;
            if (ev.deltaMode === 1) {
                unit = 28;
            } else if (ev.deltaMode === 2) {
                unit = Math.max(viewport.clientWidth * 0.85, 320);
            }
            var scaled = raw * unit * 1.25;
            var clamped = Math.max(-420, Math.min(420, scaled));
            if (clamped === 0) {
                return;
            }

            ev.preventDefault();
            hideRichTooltip();
            marqueeState.inertiaVel = 0;
            marqueeState.wheelPending = Math.max(-1600, Math.min(1600, marqueeState.wheelPending + clamped));
            marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, performance.now() + 2000);
            ensureMarqueeRunning();
        }, { passive: false });

        /* Touch finger swipe & mouse drag with axis locking and native-feeling fling inertia */
        var drag = marqueeState.drag;

        viewport.addEventListener('pointerdown', function onMarqueePointerDown(ev) {
            if (gamesState.modalOpen) {
                return;
            }
            if (ev.pointerType === 'mouse' && ev.button !== 0) {
                return;
            }
            if (drag.active) {
                return;
            }
            var now = performance.now();
            drag.active = true;
            drag.pointerId = ev.pointerId;
            drag.pointerType = ev.pointerType || 'mouse';
            drag.startX = ev.clientX;
            drag.startY = ev.clientY;
            drag.lastX = ev.clientX;
            drag.axisLocked = null;
            drag.hasDragged = false;
            drag.captured = false;
            drag.samples = [{ x: ev.clientX, t: now }];

            marqueeState.isPointerDown = true;
            marqueeState.inertiaVel = 0;
            marqueeState.wheelPending = 0;
            ensureMarqueeRunning();
        });

        viewport.addEventListener('pointermove', function onMarqueeHoverSelfHeal(ev) {
            if (ev.pointerType === 'mouse' && !marqueeState.isHovered && !gamesState.modalOpen) {
                marqueeState.isHovered = true;
                ensureMarqueeRunning();
            }
        });

        window.addEventListener('pointermove', function onMarqueePointerMove(ev) {
            if (!drag.active || ev.pointerId !== drag.pointerId) {
                return;
            }
            if (drag.axisLocked === 'y') {
                return;
            }

            var now = performance.now();
            var totalDx = ev.clientX - drag.startX;
            var totalDy = ev.clientY - drag.startY;

            if (drag.axisLocked === null) {
                if (drag.pointerType === 'mouse') {
                    if (Math.abs(totalDx) < 5) {
                        return;
                    }
                    drag.axisLocked = 'x';
                } else {
                    if (Math.abs(totalDx) < 6 && Math.abs(totalDy) < 6) {
                        return;
                    }
                    if (Math.abs(totalDy) > Math.abs(totalDx) * 1.15) {
                        drag.axisLocked = 'y';
                        drag.active = false;
                        marqueeState.isPointerDown = false;
                        marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, now + 1000);
                        ensureMarqueeRunning();
                        return;
                    }
                    drag.axisLocked = 'x';
                }

                drag.hasDragged = true;
                drag.lastX = ev.clientX;
                drag.samples = [{ x: ev.clientX, t: now }];
                hideRichTooltip();
                viewport.classList.add('is-dragging');
                try {
                    viewport.setPointerCapture(ev.pointerId);
                    drag.captured = true;
                } catch (_err) {
                    drag.captured = false;
                }
            }

            var stepDx = ev.clientX - drag.lastX;
            drag.lastX = ev.clientX;
            if (stepDx !== 0) {
                shiftMarqueeManual(-stepDx);
            }
            drag.samples.push({ x: ev.clientX, t: now });
            while (drag.samples.length > 2 && now - drag.samples[0].t > 100) {
                drag.samples.shift();
            }
        });

        /* Guard horizontal touchmove so mobile browsers don't hijack swipes while keeping vertical scroll native */
        viewport.addEventListener('touchmove', function onMarqueeTouchMove(ev) {
            if (!ev.cancelable || !drag.active || drag.pointerType !== 'touch' || !ev.touches || ev.touches.length !== 1) {
                return;
            }
            if (drag.axisLocked === 'x') {
                ev.preventDefault();
                return;
            }
            if (drag.axisLocked === null) {
                var touch = ev.touches[0];
                var tdx = touch.clientX - drag.startX;
                var tdy = touch.clientY - drag.startY;
                if (Math.abs(tdx) > 6 && Math.abs(tdx) >= Math.abs(tdy)) {
                    ev.preventDefault();
                }
            }
        }, { passive: false });

        function finishMarqueeDrag(ev, cancelled) {
            if (!drag.active) {
                return;
            }
            if (ev && ev.pointerId !== undefined && ev.pointerId !== drag.pointerId) {
                return;
            }

            var wasDragged = drag.hasDragged;
            var wasTouch = drag.pointerType !== 'mouse';
            var samples = drag.samples;
            var pid = drag.pointerId;
            var wasCaptured = drag.captured;

            drag.active = false;
            drag.pointerId = null;
            drag.axisLocked = null;
            drag.hasDragged = false;
            drag.captured = false;
            drag.samples = [];

            marqueeState.isPointerDown = false;
            viewport.classList.remove('is-dragging');
            if (wasCaptured && pid !== null) {
                try {
                    viewport.releasePointerCapture(pid);
                } catch (_err) {
                    /* Pointer capture already released. */
                }
            }
            if (!wasTouch && ev && typeof ev.clientX === 'number' && typeof ev.clientY === 'number') {
                var vpBounds = viewport.getBoundingClientRect();
                if (
                    ev.clientX < vpBounds.left
                    || ev.clientX > vpBounds.right
                    || ev.clientY < vpBounds.top
                    || ev.clientY > vpBounds.bottom
                ) {
                    marqueeState.isHovered = false;
                }
            }

            var now = performance.now();
            if (wasDragged) {
                marqueeState.suppressClickUntil = now + 400;
                if (!cancelled && samples.length >= 2) {
                    var lastSample = samples[samples.length - 1];
                    if (now - lastSample.t < 95) {
                        while (samples.length > 2 && lastSample.t - samples[0].t > 110) {
                            samples.shift();
                        }
                        var spanSec = (lastSample.t - samples[0].t) / 1000;
                        if (spanSec > 0.008) {
                            var rawVel = -(lastSample.x - samples[0].x) / spanSec;
                            if (Math.abs(rawVel) > 55) {
                                marqueeState.inertiaVel = Math.max(-3000, Math.min(3000, rawVel));
                            }
                        }
                    }
                }
            }

            marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, now + (wasTouch ? 2200 : 1600));
            ensureMarqueeRunning();
        }

        window.addEventListener('pointerup', function onMarqueePointerUp(ev) {
            finishMarqueeDrag(ev, false);
        });
        window.addEventListener('pointercancel', function onMarqueePointerCancel(ev) {
            finishMarqueeDrag(ev, true);
        });
        window.addEventListener('blur', function onMarqueeWindowBlur() {
            if (drag.active) {
                finishMarqueeDrag(null, true);
            }
        });

        /* Suppress accidental cover click immediately after a drag gesture */
        viewport.addEventListener('click', function onMarqueeClickCapture(ev) {
            if (performance.now() < marqueeState.suppressClickUntil) {
                ev.preventDefault();
                ev.stopPropagation();
            }
        }, true);

        viewport.addEventListener('dragstart', function onMarqueeDragStart(ev) {
            ev.preventDefault();
        });

        /* Auto-pause on keyboard focus and support Left/Right arrow scrolling */
        viewport.addEventListener('focusin', function onMarqueeFocusIn(ev) {
            if (!isElementFocusVisible(ev.target)) {
                return;
            }
            marqueeState.isFocused = true;
            var vpRect = viewport.getBoundingClientRect();
            var targetRect = ev.target.getBoundingClientRect();
            if (targetRect.left < vpRect.left + 24) {
                marqueeState.wheelPending += targetRect.left - (vpRect.left + 48);
            } else if (targetRect.right > vpRect.right - 24) {
                marqueeState.wheelPending += targetRect.right - (vpRect.right - 48);
            }
            ensureMarqueeRunning();
        });

        viewport.addEventListener('focusout', function onMarqueeFocusOut(ev) {
            if (!viewport.contains(ev.relatedTarget)) {
                marqueeState.isFocused = false;
                marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, performance.now() + 600);
                ensureMarqueeRunning();
            }
        });

        viewport.addEventListener('keydown', function onMarqueeKeyDown(ev) {
            if (gamesState.modalOpen) {
                return;
            }
            if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
                ev.preventDefault();
                hideRichTooltip();
                marqueeState.inertiaVel = 0;
                var step = ev.key === 'ArrowRight' ? 250 : -250;
                marqueeState.wheelPending = Math.max(-1600, Math.min(1600, marqueeState.wheelPending + step));
                marqueeState.autoResumeAt = Math.max(marqueeState.autoResumeAt, performance.now() + 2000);
                ensureMarqueeRunning();
            }
        });

        ensureMarqueeRunning();
    }

    function updateGamesStaticCopy() {
        var leadEl = document.getElementById('games-section-lead');
        if (leadEl) {
            leadEl.textContent = tSite('games.subtitle', {
                games: GAMES_ONLY_LIST.length,
                apps: SOFTWARE_ONLY_LIST.length,
            });
        }

        var statGames = document.getElementById('games-stat-games');
        if (statGames) {
            statGames.textContent = String(GAMES_ONLY_LIST.length);
        }

        var statApps = document.getElementById('games-stat-apps');
        if (statApps) {
            statApps.textContent = String(SOFTWARE_ONLY_LIST.length);
        }

        var catGameCount = document.getElementById('games-cat-count-game');
        var catSwCount = document.getElementById('games-cat-count-software');
        var catAllCount = document.getElementById('games-cat-count-all');
        if (catGameCount) {
            catGameCount.textContent = String(GAMES_ONLY_LIST.length);
        }
        if (catSwCount) {
            catSwCount.textContent = String(SOFTWARE_ONLY_LIST.length);
        }
        if (catAllCount) {
            catAllCount.textContent = String(SUPPORTED_CATALOG.length);
        }

        updateGamesTooltips();
    }

    function updateCategoryColumnTooltips() {
        var cat = gamesState.category;
        setRichTooltip(
            document.getElementById('games-th-p2p'),
            tSite('games.col_p2p'),
            tSite(pickCategoryKey(cat, 'games.tip_p2p_col_game', 'games.tip_p2p_col_software', 'games.tip_p2p_col')),
            'partial'
        );
        setRichTooltip(
            document.getElementById('games-th-platforms'),
            tSite('games.col_platforms'),
            tSite(pickCategoryKey(cat, 'games.tip_platforms_col_game', 'games.tip_platforms_col_software', 'games.tip_platforms_col')),
            'neutral'
        );
        setRichTooltip(
            document.getElementById('games-th-resolver'),
            tSite('games.col_resolver'),
            tSite(pickCategoryKey(cat, 'games.tip_resolver_col_game', 'games.tip_resolver_col_software', 'games.tip_resolver_col')),
            'resolver'
        );
    }

    function updateGamesTooltips() {
        var fullCount = GAMES_ONLY_LIST.filter(function isFull(i) { return i.p2p === 'full'; }).length;
        var hostCount = GAMES_ONLY_LIST.filter(function isHost(i) { return i.p2p === 'host'; }).length;
        var partialCount = GAMES_ONLY_LIST.filter(function isPart(i) { return i.p2p === 'partial'; }).length;

        setRichTooltip(
            document.getElementById('games-eyebrow-pill'),
            tSite('games.stat_universal_label'),
            tSite('games.stat_universal_sub'),
            'partial'
        );
        setRichTooltip(
            document.getElementById('games-summary-games'),
            tSite('games.stat_games_label'),
            tSite('games.stat_games_sub', {
                full: fullCount,
                host: hostCount,
                partial: partialCount,
            }),
            'full'
        );
        setRichTooltip(
            document.getElementById('games-summary-apps'),
            tSite('games.stat_apps_label'),
            tSite('games.stat_apps_sub'),
            'partial'
        );
        setRichTooltip(
            document.getElementById('games-summary-platforms'),
            tSite('games.stat_platforms_label'),
            'PC · PS5 · PS4 · PS3 · Xbox · Android · iOS',
            'neutral'
        );
        updateCategoryColumnTooltips();

        var byId = {};
        GAMES_ONLY_LIST.forEach(function mapGame(g) {
            byId[g.id] = g;
        });
        document.querySelectorAll('.marquee-jacket[data-marquee-id]').forEach(function syncMarqueeTip(btn) {
            var item = byId[btn.getAttribute('data-marquee-id')];
            if (!item) {
                return;
            }
            var p2pMeta = P2P_META[item.p2p] || P2P_META.verified;
            setRichTooltip(
                btn,
                getCatalogItemName(item) + ' · ' + tSite(p2pMeta.labelKey),
                tSite(getP2pDescKey(item.p2p, item.category)),
                item.p2p
            );
        });
    }

    function closeGamesDropdowns(exceptId) {
        [
            { btnId: 'games-p2p-btn', menuId: 'games-p2p-menu' },
            { btnId: 'games-platform-btn', menuId: 'games-platform-menu' },
        ].forEach(function closeOne(pair) {
            if (exceptId && pair.menuId === exceptId) {
                return;
            }
            var btn = document.getElementById(pair.btnId);
            var menu = document.getElementById(pair.menuId);
            if (btn) {
                btn.setAttribute('aria-expanded', 'false');
            }
            if (menu) {
                menu.hidden = true;
            }
        });
    }

    function renderGamesFilters() {
        var p2pBtn = document.getElementById('games-p2p-btn');
        var p2pLabel = document.getElementById('games-p2p-label');
        var p2pDot = document.getElementById('games-p2p-btn-dot');
        var p2pMenu = document.getElementById('games-p2p-menu');
        var platBtn = document.getElementById('games-platform-btn');
        var platLabel = document.getElementById('games-platform-label');
        var platMenu = document.getElementById('games-platform-menu');
        var pool = getCategoryPool();

        if (p2pBtn && p2pLabel && p2pMenu) {
            p2pMenu.innerHTML = '';
            p2pBtn.setAttribute('aria-label', tSite('games.col_p2p'));
            var platformPool = pool.filter(function byPlat(item) {
                return platformMatchesFilter(item.platforms, gamesState.platformFilter);
            });

            var p2pOptions = [
                { key: 'all', labelKey: 'games.filter_p2p_all', dot: null },
                { key: 'full', labelKey: 'games.p2p_full', dot: 'full' },
                { key: 'host', labelKey: 'games.p2p_host', dot: 'host' },
                { key: 'partial', labelKey: 'games.p2p_partial', dot: 'partial' },
                { key: 'verified', labelKey: 'games.p2p_verified', dot: 'verified' },
                { key: 'resolver', labelKey: 'games.filter_resolver', dot: 'resolver' },
            ];

            var activeP2pText = tSite('games.filter_p2p_all');
            var activeP2pDot = null;

            p2pOptions.forEach(function addP2pOpt(opt) {
                var count = platformPool.filter(function countMatch(item) {
                    if (opt.key === 'all') {
                        return true;
                    }
                    if (opt.key === 'resolver') {
                        return item.resolver !== 'no';
                    }
                    return item.p2p === opt.key;
                }).length;

                if (opt.key !== 'all' && count === 0 && gamesState.p2pFilter !== opt.key) {
                    return;
                }

                var isActive = gamesState.p2pFilter === opt.key;
                var labelText = tSite(opt.labelKey);
                if (isActive) {
                    activeP2pText = opt.key === 'all' ? labelText : labelText + ' (' + count + ')';
                    activeP2pDot = opt.dot;
                }

                var optBtn = document.createElement('button');
                optBtn.type = 'button';
                optBtn.className = 'games-dropdown-option' + (isActive ? ' is-active' : '');
                optBtn.setAttribute('role', 'option');
                optBtn.setAttribute('aria-selected', isActive ? 'true' : 'false');

                var left = document.createElement('span');
                left.className = 'games-dropdown-option-left';
                if (opt.dot) {
                    var dot = document.createElement('span');
                    dot.className = 'games-dropdown-dot games-dropdown-dot--' + opt.dot;
                    dot.setAttribute('aria-hidden', 'true');
                    left.appendChild(dot);
                }
                var txt = document.createElement('span');
                txt.textContent = labelText;
                left.appendChild(txt);
                optBtn.appendChild(left);

                var right = document.createElement('span');
                right.className = 'games-dropdown-option-right';
                var cnt = document.createElement('span');
                cnt.className = 'games-dropdown-count';
                cnt.textContent = String(count);
                right.appendChild(cnt);
                if (isActive) {
                    right.appendChild(createIconSvg('check', 'icon-xs games-dropdown-check'));
                }
                optBtn.appendChild(right);

                optBtn.addEventListener('click', function onPickP2p() {
                    gamesState.p2pFilter = opt.key;
                    closeGamesDropdowns();
                    renderGamesExplorer();
                });

                p2pMenu.appendChild(optBtn);
            });

            p2pLabel.textContent = activeP2pText;
            p2pBtn.classList.toggle('is-filtered', gamesState.p2pFilter !== 'all');
            if (p2pDot) {
                if (activeP2pDot) {
                    p2pDot.className = 'games-dropdown-dot games-dropdown-dot--' + activeP2pDot;
                    p2pDot.hidden = false;
                } else {
                    p2pDot.hidden = true;
                }
            }
        }

        if (platBtn && platLabel && platMenu) {
            platMenu.innerHTML = '';
            platBtn.setAttribute('aria-label', tSite('games.col_platforms'));
            var p2pPool = pool.filter(function byP2p(item) {
                if (gamesState.p2pFilter === 'resolver') {
                    return item.resolver !== 'no';
                }
                return gamesState.p2pFilter === 'all' || item.p2p === gamesState.p2pFilter;
            });

            var activePlatText = tSite('games.filter_platform_all');

            PLATFORM_FILTERS.forEach(function addPlatOpt(opt) {
                if (opt.cats.indexOf(gamesState.category) === -1) {
                    return;
                }
                var count = p2pPool.filter(function countPlat(item) {
                    return platformMatchesFilter(item.platforms, opt.key);
                }).length;

                if (opt.key !== 'all' && count === 0 && gamesState.platformFilter !== opt.key) {
                    return;
                }

                var isActive = gamesState.platformFilter === opt.key;
                var labelText = opt.labelKey ? tSite(opt.labelKey) : opt.label;
                if (isActive) {
                    activePlatText = opt.key === 'all' ? labelText : labelText + ' (' + count + ')';
                }

                var optBtn = document.createElement('button');
                optBtn.type = 'button';
                optBtn.className = 'games-dropdown-option' + (isActive ? ' is-active' : '');
                optBtn.setAttribute('role', 'option');
                optBtn.setAttribute('aria-selected', isActive ? 'true' : 'false');

                var left = document.createElement('span');
                left.className = 'games-dropdown-option-left';
                var txt = document.createElement('span');
                txt.textContent = labelText;
                left.appendChild(txt);
                optBtn.appendChild(left);

                var right = document.createElement('span');
                right.className = 'games-dropdown-option-right';
                var cnt = document.createElement('span');
                cnt.className = 'games-dropdown-count';
                cnt.textContent = String(count);
                right.appendChild(cnt);
                if (isActive) {
                    right.appendChild(createIconSvg('check', 'icon-xs games-dropdown-check'));
                }
                optBtn.appendChild(right);

                optBtn.addEventListener('click', function onPickPlat() {
                    gamesState.platformFilter = opt.key;
                    closeGamesDropdowns();
                    renderGamesExplorer();
                });

                platMenu.appendChild(optBtn);
            });

            platLabel.textContent = activePlatText;
            platBtn.classList.toggle('is-filtered', gamesState.platformFilter !== 'all');
        }
    }

    function renderP2pLegend() {
        var toggleBtn = document.getElementById('games-legend-toggle');
        var legendEl = document.getElementById('games-p2p-legend');
        if (toggleBtn) {
            toggleBtn.classList.toggle('is-active', gamesState.legendOpen);
            toggleBtn.setAttribute('aria-expanded', gamesState.legendOpen ? 'true' : 'false');
        }
        if (!legendEl) {
            return;
        }
        legendEl.hidden = !gamesState.legendOpen;
        if (!gamesState.legendOpen) {
            return;
        }

        legendEl.innerHTML = '';
        var grid = document.createElement('div');
        grid.className = 'games-p2p-legend-grid';

        ['full', 'host', 'partial', 'verified'].forEach(function addLegendEntry(key) {
            var item = document.createElement('div');
            item.className = 'games-p2p-legend-item';
            item.appendChild(createP2pBadge(key, gamesState.category, true));

            var desc = document.createElement('p');
            desc.className = 'games-p2p-legend-desc';
            desc.textContent = tSite(getP2pDescKey(key, gamesState.category));
            item.appendChild(desc);

            grid.appendChild(item);
        });

        legendEl.appendChild(grid);
    }

    function updateGamesSortHeaders() {
        document.querySelectorAll('#games-compat-table thead th[data-games-sort]').forEach(function syncTh(th) {
            var field = th.getAttribute('data-games-sort');
            var isSorted = field === gamesState.sortField;
            th.classList.toggle('is-sorted', isSorted);
            th.setAttribute('aria-sort', isSorted ? (gamesState.sortDir === 'asc' ? 'ascending' : 'descending') : 'none');
            var arrowUse = th.querySelector('.games-sort-arrow use');
            if (arrowUse) {
                arrowUse.setAttribute('href', gamesState.sortDir === 'desc' ? '#icon-chevron-down' : '#icon-chevron-up');
            }
        });
    }

    function renderGamesTable(items) {
        var tbody = document.getElementById('games-table-tbody');
        if (!tbody) {
            return;
        }
        tbody.innerHTML = '';

        if (items.length === 0) {
            var emptyTr = document.createElement('tr');
            var emptyTd = document.createElement('td');
            emptyTd.colSpan = 5;
            emptyTd.className = 'games-empty-cell';
            emptyTd.textContent = tSite('games.empty_filter');
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
            return;
        }

        items.forEach(function renderRow(item) {
            var tr = document.createElement('tr');
            if (item.toolkit) {
                tr.className = 'is-featured-row';
            }

            /* Column 1: Cover Thumbnail + Title (+ Toolkit badge) */
            var tdTitle = document.createElement('td');
            var titleWrap = document.createElement('div');
            titleWrap.className = 'games-cell-title';

            var thumb = document.createElement('div');
            thumb.className = 'games-thumb' + (item.category === 'software' ? ' games-thumb--software' : '');
            attachCoverArtwork(thumb, item);

            var meta = document.createElement('div');
            meta.className = 'games-title-meta';

            var nameEl = document.createElement('span');
            nameEl.className = 'games-title-name';
            nameEl.textContent = getCatalogItemName(item);
            meta.appendChild(nameEl);

            if (item.toolkit) {
                var tk = document.createElement('span');
                tk.className = 'games-toolkit-tag';
                var tkLabel = tSite('games.badge_toolkit', { game: item.toolkit });
                setRichTooltip(tk, tkLabel, tSite('games.modal_toolkit_note', { game: item.toolkit }), 'host');
                tk.appendChild(createIconSvg('crown', 'icon-xs'));
                var tkText = document.createElement('span');
                tkText.textContent = tkLabel;
                tk.appendChild(tkText);
                meta.appendChild(tk);
            }

            titleWrap.appendChild(thumb);
            titleWrap.appendChild(meta);
            tdTitle.appendChild(titleWrap);

            /* Column 2: P2P Behavior */
            var tdP2p = document.createElement('td');
            tdP2p.appendChild(createP2pBadge(item.p2p, item.category));

            /* Column 3: Tested Platforms */
            var tdPlat = document.createElement('td');
            tdPlat.appendChild(createPlatformChips(item.platforms, item.category));

            /* Column 4: Username Resolving */
            var tdRes = document.createElement('td');
            tdRes.appendChild(createResolverIndicator(item, true));

            /* Column 5: Additional Notes */
            var tdNotes = document.createElement('td');
            tdNotes.className = 'games-cell-notes';
            var noteText = getCatalogItemNote(item);
            if (noteText) {
                noteText.split('\n').forEach(function addNoteLine(line) {
                    var div = document.createElement('div');
                    div.className = 'games-note-line';
                    div.textContent = line;
                    tdNotes.appendChild(div);
                });
            } else {
                var dash = document.createElement('span');
                dash.className = 'games-note-empty';
                dash.textContent = '—';
                tdNotes.appendChild(dash);
            }

            tr.appendChild(tdTitle);
            tr.appendChild(tdP2p);
            tr.appendChild(tdPlat);
            tr.appendChild(tdRes);
            tr.appendChild(tdNotes);

            tr.addEventListener('click', function onRowClick() {
                openGameDetailModal(item, items);
            });

            tbody.appendChild(tr);
        });
    }

    function renderGamesCoverGrid(items) {
        var grid = document.getElementById('games-cover-grid');
        var moreWrap = document.getElementById('games-grid-more-wrap');
        var moreLabel = document.getElementById('games-grid-more-label');
        var moreIconUse = document.querySelector('#games-grid-more-icon use');
        if (!grid) {
            return;
        }
        grid.innerHTML = '';

        if (items.length === 0) {
            var empty = document.createElement('div');
            empty.className = 'games-grid-empty';
            empty.textContent = tSite('games.empty_filter');
            grid.appendChild(empty);
            if (moreWrap) {
                moreWrap.hidden = true;
            }
            return;
        }

        var hasActiveFilter = (
            gamesState.p2pFilter !== 'all'
            || gamesState.platformFilter !== 'all'
            || gamesState.searchQuery.trim() !== ''
        );
        var shouldCap = !hasActiveFilter && !gamesState.gridExpanded && items.length > INITIAL_COVERS_LIMIT;
        var visibleItems = shouldCap ? items.slice(0, INITIAL_COVERS_LIMIT) : items;

        visibleItems.forEach(function renderCard(item) {
            var card = document.createElement('button');
            card.type = 'button';
            card.className = 'game-jacket-card game-jacket-card--' + item.p2p;
            card.setAttribute('aria-label', getCatalogItemName(item));

            var media = document.createElement('div');
            media.className = 'game-jacket-media';
            attachCoverArtwork(media, item);

            var sheen = document.createElement('span');
            sheen.className = 'game-jacket-sheen';
            sheen.setAttribute('aria-hidden', 'true');
            media.appendChild(sheen);

            var topBar = document.createElement('div');
            topBar.className = 'game-jacket-top';

            var p2pMetaCard = P2P_META[item.p2p] || P2P_META.verified;
            var p2pChip = document.createElement('span');
            p2pChip.className = 'game-jacket-p2p game-jacket-p2p--' + item.p2p;
            var p2pCardLabel = tSite(p2pMetaCard.labelKey);
            p2pChip.textContent = p2pCardLabel;
            setRichTooltip(p2pChip, p2pCardLabel, tSite(getP2pDescKey(item.p2p, item.category)), item.p2p);
            topBar.appendChild(p2pChip);

            if (item.toolkit || item.resolver !== 'no') {
                var iconsWrap = document.createElement('div');
                iconsWrap.className = 'game-jacket-icons';

                if (item.toolkit) {
                    var tkPill = document.createElement('span');
                    tkPill.className = 'game-jacket-icon-pill game-jacket-icon-pill--toolkit';
                    setRichTooltip(
                        tkPill,
                        tSite('games.badge_toolkit', { game: item.toolkit }),
                        tSite('games.modal_toolkit_note', { game: item.toolkit }),
                        'host'
                    );
                    tkPill.appendChild(createIconSvg('crown', 'icon-xs'));
                    iconsWrap.appendChild(tkPill);
                }
                if (item.resolver === 'ps3') {
                    var resPill = document.createElement('span');
                    resPill.className = 'game-jacket-icon-pill game-jacket-icon-pill--resolver';
                    setRichTooltip(
                        resPill,
                        tSite('games.resolver_ps3'),
                        tSite('games.modal_resolver_ps3_desc'),
                        'full'
                    );
                    resPill.appendChild(createIconSvg('user-round-check', 'icon-xs'));
                    iconsWrap.appendChild(resPill);
                } else if (item.resolver === 'plugins') {
                    var plugPill = document.createElement('span');
                    plugPill.className = 'game-jacket-icon-pill game-jacket-icon-pill--plugins';
                    setRichTooltip(
                        plugPill,
                        tSite('games.resolver_plugins'),
                        tSite('games.modal_resolver_plugins_desc'),
                        'resolver'
                    );
                    plugPill.appendChild(createIconSvg('scan-eye', 'icon-xs'));
                    iconsWrap.appendChild(plugPill);
                }
                topBar.appendChild(iconsWrap);
            }

            media.appendChild(topBar);

            var overlay = document.createElement('div');
            overlay.className = 'game-jacket-overlay';

            var titleEl = document.createElement('h4');
            titleEl.className = 'game-jacket-title';
            titleEl.textContent = getCatalogItemName(item);
            overlay.appendChild(titleEl);

            var bottomRow = document.createElement('div');
            bottomRow.className = 'game-jacket-bottom-row';

            var platsWrap = document.createElement('div');
            platsWrap.className = 'game-jacket-platforms';
            item.platforms.slice(0, 3).forEach(function addMicroPlat(p) {
                var chip = document.createElement('span');
                chip.className = 'game-jacket-plat';
                chip.setAttribute('dir', 'ltr');
                chip.textContent = p === 'Xbox Series X|S' ? 'Xbox X|S' : (p === 'PC (Microsoft Store)' ? 'PC' : formatPlatformLabel(p));
                var platTip = getPlatformTipInfo(p, item.category);
                setRichTooltip(chip, platTip.title, platTip.body, platTip.variant);
                platsWrap.appendChild(chip);
            });
            if (item.platforms.length > 3) {
                var morePlat = document.createElement('span');
                morePlat.className = 'game-jacket-plat';
                morePlat.setAttribute('dir', 'ltr');
                morePlat.textContent = '+' + (item.platforms.length - 3);
                platsWrap.appendChild(morePlat);
            }
            bottomRow.appendChild(platsWrap);

            if (item.noteKey) {
                var noteDot = document.createElement('span');
                noteDot.className = 'game-jacket-note-dot';
                setRichTooltip(noteDot, tSite('games.modal_notes_heading'), getCatalogItemNote(item), 'partial');
                noteDot.appendChild(createIconSvg('info', 'icon-xs'));
                bottomRow.appendChild(noteDot);
            }

            overlay.appendChild(bottomRow);
            media.appendChild(overlay);
            card.appendChild(media);

            card.addEventListener('click', function onOpenCard() {
                openGameDetailModal(item, items);
            });

            grid.appendChild(card);
        });

        if (moreWrap && moreLabel) {
            if (!hasActiveFilter && items.length > INITIAL_COVERS_LIMIT) {
                moreWrap.hidden = false;
                moreLabel.textContent = gamesState.gridExpanded
                    ? tSite('games.show_less_covers')
                    : tSite('games.show_all_covers', { count: items.length });
                if (moreIconUse) {
                    moreIconUse.setAttribute('href', gamesState.gridExpanded ? '#icon-chevron-up' : '#icon-chevron-down');
                }
            } else {
                moreWrap.hidden = true;
            }
        }
    }

    function syncGamesTabsUi() {
        document.querySelectorAll('#games-category-tabs [data-games-cat]').forEach(function syncCat(btn) {
            var active = btn.getAttribute('data-games-cat') === gamesState.category;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        document.querySelectorAll('#games-view-tabs [data-games-view]').forEach(function syncView(btn) {
            var active = btn.getAttribute('data-games-view') === gamesState.view;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });

        var tableView = document.getElementById('games-table-view');
        var gridView = document.getElementById('games-grid-view');
        if (tableView) {
            tableView.hidden = gamesState.view !== 'table';
        }
        if (gridView) {
            gridView.hidden = gamesState.view !== 'jackets';
        }
    }

    function renderGamesExplorer() {
        syncGamesTabsUi();
        updateCategoryColumnTooltips();
        renderGamesFilters();
        renderP2pLegend();
        updateGamesSortHeaders();

        var pool = getCategoryPool();
        var filtered = getFilteredCatalog();

        var countEl = document.getElementById('games-results-count');
        if (countEl) {
            countEl.textContent = tSite('games.showing_count', {
                shown: filtered.length,
                total: pool.length,
            });
        }

        var resetBtn = document.getElementById('games-reset-filters-btn');
        if (resetBtn) {
            var hasFilters = (
                gamesState.p2pFilter !== 'all'
                || gamesState.platformFilter !== 'all'
                || gamesState.searchQuery.trim() !== ''
            );
            resetBtn.hidden = !hasFilters;
        }

        if (gamesState.view === 'table') {
            renderGamesTable(filtered);
        } else {
            renderGamesCoverGrid(filtered);
        }
        hideRichTooltip();
    }

    function renderGameDetailModal() {
        var item = gamesState.modalList[gamesState.modalIndex];
        if (!item) {
            return;
        }

        var ambientEl = document.getElementById('game-modal-ambient');
        if (ambientEl) {
            if (item.cover) {
                ambientEl.style.backgroundImage = 'url("' + resolveCoverUrl(item.cover) + '")';
            } else {
                ambientEl.style.backgroundImage = 'radial-gradient(circle at 30% 30%, ' + (item.brandA || '#3b82f6') + ', ' + (item.brandB || '#0f172a') + ')';
            }
        }

        var topBadges = document.getElementById('game-modal-top-badges');
        if (topBadges) {
            topBadges.innerHTML = '';
            var catBadge = document.createElement('span');
            catBadge.className = 'badge badge-muted';
            catBadge.textContent = tSite(item.category === 'software' ? 'games.category_software' : 'games.category_game');
            topBadges.appendChild(catBadge);

            if (item.toolkit) {
                var tkBadge = document.createElement('span');
                tkBadge.className = 'games-toolkit-tag';
                var modalTkLabel = tSite('games.badge_toolkit', { game: item.toolkit });
                setRichTooltip(tkBadge, modalTkLabel, tSite('games.modal_toolkit_note', { game: item.toolkit }), 'host');
                tkBadge.appendChild(createIconSvg('crown', 'icon-xs'));
                var tkTxt = document.createElement('span');
                tkTxt.textContent = modalTkLabel;
                tkBadge.appendChild(tkTxt);
                topBadges.appendChild(tkBadge);
            }
        }

        var coverCol = document.getElementById('game-modal-cover-col');
        if (coverCol) {
            coverCol.innerHTML = '';
            attachCoverArtwork(coverCol, item);
        }

        var titleEl = document.getElementById('game-modal-title');
        if (titleEl) {
            titleEl.textContent = getCatalogItemName(item);
        }

        var p2pMeta = P2P_META[item.p2p] || P2P_META.verified;
        var p2pBadgeWrap = document.getElementById('game-modal-p2p-badge-wrap');
        if (p2pBadgeWrap) {
            p2pBadgeWrap.innerHTML = '';
            p2pBadgeWrap.appendChild(createP2pBadge(item.p2p, item.category));
        }
        var p2pDesc = document.getElementById('game-modal-p2p-desc');
        if (p2pDesc) {
            p2pDesc.textContent = tSite(getP2pDescKey(item.p2p, item.category));
        }

        var toolkitCard = document.getElementById('game-modal-toolkit-card');
        var toolkitDesc = document.getElementById('game-modal-toolkit-desc');
        if (toolkitCard && toolkitDesc) {
            if (item.toolkit) {
                toolkitCard.hidden = false;
                toolkitDesc.textContent = tSite('games.modal_toolkit_note', { game: item.toolkit });
            } else {
                toolkitCard.hidden = true;
            }
        }

        var platWrap = document.getElementById('game-modal-platforms');
        if (platWrap) {
            platWrap.innerHTML = '';
            platWrap.appendChild(createPlatformChips(item.platforms, item.category));
        }

        var resBadgeWrap = document.getElementById('game-modal-resolver-badge');
        var resDesc = document.getElementById('game-modal-resolver-desc');
        var resLink = document.getElementById('game-modal-resolver-link');
        if (resBadgeWrap) {
            resBadgeWrap.innerHTML = '';
            if (item.resolver === 'no') {
                var noBadge = document.createElement('span');
                noBadge.className = 'games-resolver-badge games-resolver-badge--none';
                noBadge.appendChild(createIconSvg('x', 'icon-xs'));
                var noBadgeTxt = document.createElement('span');
                noBadgeTxt.textContent = tSite('games.modal_resolver_none_desc');
                noBadge.appendChild(noBadgeTxt);
                resBadgeWrap.appendChild(noBadge);
            } else {
                resBadgeWrap.appendChild(createResolverIndicator(item, false));
            }
        }
        if (resDesc) {
            if (item.resolver === 'ps3') {
                resDesc.hidden = false;
                resDesc.textContent = tSite('games.modal_resolver_ps3_desc');
            } else if (item.resolver === 'plugins') {
                resDesc.hidden = false;
                resDesc.textContent = tSite('games.modal_resolver_plugins_desc');
            } else {
                resDesc.hidden = true;
                resDesc.textContent = '';
            }
        }
        if (resLink) {
            resLink.hidden = item.resolver === 'no';
        }

        var notesCard = document.getElementById('game-modal-notes-card');
        var notesBody = document.getElementById('game-modal-notes-body');
        var noteText = getCatalogItemNote(item);
        if (notesCard && notesBody) {
            notesBody.innerHTML = '';
            if (noteText) {
                notesCard.hidden = false;
                noteText.split('\n').forEach(function addModalNote(line) {
                    var p = document.createElement('div');
                    p.textContent = line;
                    notesBody.appendChild(p);
                });
            } else {
                notesCard.hidden = true;
            }
        }

        var prevBtn = document.getElementById('game-modal-prev');
        var nextBtn = document.getElementById('game-modal-next');
        var closeBtn = document.getElementById('game-modal-close');
        if (prevBtn) {
            prevBtn.disabled = gamesState.modalList.length <= 1;
            prevBtn.setAttribute('aria-label', tSite('games.modal_prev'));
        }
        if (nextBtn) {
            nextBtn.disabled = gamesState.modalList.length <= 1;
            nextBtn.setAttribute('aria-label', tSite('games.modal_next'));
        }
        if (closeBtn) {
            closeBtn.setAttribute('aria-label', tSite('games.modal_close'));
        }
    }

    function openGameDetailModal(item, contextList) {
        var modal = document.getElementById('game-detail-modal');
        if (!modal) {
            return;
        }
        hideRichTooltip();
        var list = Array.isArray(contextList) && contextList.length > 0 ? contextList : SUPPORTED_CATALOG;
        var idx = list.indexOf(item);
        gamesState.modalList = list;
        gamesState.modalIndex = idx >= 0 ? idx : 0;
        gamesState.lastFocusedBeforeModal = document.activeElement;
        gamesState.modalOpen = true;
        onMarqueeModalToggle(true);
        renderGameDetailModal();
        modal.hidden = false;
        var closeBtn = document.getElementById('game-modal-close');
        if (closeBtn) {
            closeBtn.focus();
        }
    }

    function closeGameDetailModal() {
        if (!gamesState.modalOpen) {
            return;
        }
        var modal = document.getElementById('game-detail-modal');
        if (modal) {
            modal.hidden = true;
        }
        gamesState.modalOpen = false;
        if (gamesState.lastFocusedBeforeModal && typeof gamesState.lastFocusedBeforeModal.focus === 'function') {
            gamesState.lastFocusedBeforeModal.focus();
        }
        gamesState.lastFocusedBeforeModal = null;
        onMarqueeModalToggle(false);
    }

    function stepGameDetailModal(delta) {
        if (!gamesState.modalList.length) {
            return;
        }
        var len = gamesState.modalList.length;
        gamesState.modalIndex = (gamesState.modalIndex + delta + len) % len;
        renderGameDetailModal();
    }

    function renderGamesSection() {
        updateGamesStaticCopy();
        renderGamesExplorer();
        if (gamesState.modalOpen) {
            renderGameDetailModal();
        }
    }

    function initGamesSection() {
        buildMarqueeWall();
        initInteractiveMarquee();

        document.querySelectorAll('.games-summary-pill[data-summary-cat]').forEach(function bindSummaryPill(btn) {
            btn.addEventListener('click', function onSummaryJump() {
                var targetCat = btn.getAttribute('data-summary-cat') || 'game';
                gamesState.category = targetCat;
                gamesState.p2pFilter = 'all';
                gamesState.platformFilter = 'all';
                gamesState.gridExpanded = false;
                renderGamesExplorer();
                var explorer = document.getElementById('games-explorer');
                if (explorer && typeof explorer.scrollIntoView === 'function') {
                    explorer.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            });
        });

        document.querySelectorAll('#games-category-tabs [data-games-cat]').forEach(function bindCat(btn) {
            btn.addEventListener('click', function onClickCat() {
                var nextCat = btn.getAttribute('data-games-cat') || 'game';
                if (nextCat === gamesState.category) {
                    return;
                }
                gamesState.category = nextCat;
                gamesState.platformFilter = 'all';
                gamesState.p2pFilter = 'all';
                gamesState.gridExpanded = false;
                renderGamesExplorer();
            });
        });

        document.querySelectorAll('#games-view-tabs [data-games-view]').forEach(function bindView(btn) {
            btn.addEventListener('click', function onClickView() {
                var nextView = btn.getAttribute('data-games-view') || 'table';
                if (nextView === gamesState.view) {
                    return;
                }
                gamesState.view = nextView;
                renderGamesExplorer();
            });
        });

        function bindGamesDropdown(btnId, menuId) {
            var btn = document.getElementById(btnId);
            var menu = document.getElementById(menuId);
            if (!btn || !menu) {
                return;
            }
            btn.addEventListener('click', function onToggleDropdown(ev) {
                ev.stopPropagation();
                var willOpen = menu.hidden;
                closeGamesDropdowns(willOpen ? menuId : null);
                Core.closeThemeDropdown();
                Core.closeLangDropdown();
                menu.hidden = !willOpen;
                btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
            });
        }

        bindGamesDropdown('games-p2p-btn', 'games-p2p-menu');
        bindGamesDropdown('games-platform-btn', 'games-platform-menu');

        Core.onOutsideDismiss(function dismissGamesDropdowns(ev) {
            var p2pWrap = document.getElementById('games-p2p-dropdown');
            var platWrap = document.getElementById('games-platform-dropdown');
            if (!Core.isEventInside(ev, p2pWrap) && !Core.isEventInside(ev, platWrap)) {
                closeGamesDropdowns();
            }
        });
        Core.onClosePopups(function closeOnPopupEvent() {
            closeGamesDropdowns();
        });

        var legendToggle = document.getElementById('games-legend-toggle');
        if (legendToggle) {
            legendToggle.addEventListener('click', function onToggleLegend() {
                gamesState.legendOpen = !gamesState.legendOpen;
                renderP2pLegend();
            });
        }

        var searchInput = document.getElementById('games-search-input');
        if (searchInput) {
            searchInput.addEventListener('input', function onSearchGames() {
                gamesState.searchQuery = searchInput.value;
                renderGamesExplorer();
            });
        }

        var resetBtn = document.getElementById('games-reset-filters-btn');
        if (resetBtn) {
            resetBtn.addEventListener('click', function onResetGames() {
                gamesState.p2pFilter = 'all';
                gamesState.platformFilter = 'all';
                gamesState.searchQuery = '';
                if (searchInput) {
                    searchInput.value = '';
                }
                renderGamesExplorer();
            });
        }

        var moreBtn = document.getElementById('games-grid-more-btn');
        if (moreBtn) {
            moreBtn.addEventListener('click', function onToggleMoreCovers() {
                gamesState.gridExpanded = !gamesState.gridExpanded;
                renderGamesExplorer();
            });
        }

        document.querySelectorAll('#games-compat-table thead th[data-games-sort]').forEach(function bindSort(th) {
            function toggleSort() {
                var field = th.getAttribute('data-games-sort') || 'name';
                if (gamesState.sortField === field) {
                    gamesState.sortDir = gamesState.sortDir === 'asc' ? 'desc' : 'asc';
                } else {
                    gamesState.sortField = field;
                    gamesState.sortDir = 'asc';
                }
                renderGamesExplorer();
            }
            th.addEventListener('click', toggleSort);
            th.addEventListener('keydown', function onSortKey(ev) {
                if (ev.key === 'Enter' || ev.key === ' ') {
                    ev.preventDefault();
                    toggleSort();
                }
            });
        });

        var modalBackdrop = document.getElementById('game-modal-backdrop');
        var modalClose = document.getElementById('game-modal-close');
        var modalPrev = document.getElementById('game-modal-prev');
        var modalNext = document.getElementById('game-modal-next');
        var modalResLink = document.getElementById('game-modal-resolver-link');
        if (modalBackdrop) {
            modalBackdrop.addEventListener('click', closeGameDetailModal);
        }
        if (modalClose) {
            modalClose.addEventListener('click', closeGameDetailModal);
        }
        if (modalPrev) {
            modalPrev.addEventListener('click', function onPrevGame() {
                stepGameDetailModal(-1);
            });
        }
        if (modalNext) {
            modalNext.addEventListener('click', function onNextGame() {
                stepGameDetailModal(1);
            });
        }
        if (modalResLink) {
            modalResLink.addEventListener('click', function onJumpFromModal() {
                closeGameDetailModal();
            });
        }

        renderGamesSection();
    }


    document.addEventListener('keydown', function onGamesKeyDown(ev) {
        if (ev.key === 'Escape') {
            closeGamesDropdowns();
            closeGameDetailModal();
        } else if (gamesState.modalOpen && (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight')) {
            ev.preventDefault();
            var isRtlModal = document.documentElement.getAttribute('dir') === 'rtl';
            var stepModal = ev.key === 'ArrowRight' ? 1 : -1;
            if (isRtlModal) {
                stepModal = -stepModal;
            }
            stepGameDetailModal(stepModal);
        }
    });

    Core.onLanguageChange(renderGamesSection);

    initGamesSection();
}());
