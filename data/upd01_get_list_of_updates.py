import calendar
import requests
import json
import time
import re

import config

# Updates which are missing from the sidebar of the update history pages.
# Key: Windows version, value: update KB to (release date, OS build, heading).
unlisted_updates = {
    '1507': {
        'KB4601331': ('2021-02-09', '10240.18842', 'February 9, 2021-KB4601331 (OS Build 10240.18842)'),
    },
    '1709': {
        # Windows 10 Mobile.
        'KB4052314': ('2017-11-14', '15254.12', 'November 14, 2017&#x2014;KB4052314 (OS Build 15254.12)'),
        'KB4056342': ('2017-12-12', '15254.124', 'December 12, 2017&#x2014;KB4056342 Update for Windows 10 Mobile (OS Build 15254.124)'),
        'KB4073117': ('2018-01-05', '15254.158', 'January 5, 2018&#x2014;KB4073117 (OS Build 15254.158)'),
        'KB4077675': ('2018-02-14', '15254.248', 'February 14, 2018&#x2014;KB4077675 (OS Build 15254.248)'),
        'KB4090912': ('2018-03-15', '15254.313', 'March 15, 2018&#x2014;KB4090912 Update for Windows 10 Mobile (OS Build 15254.313)'),
        'KB4099572': ('2018-04-10', '15254.369', 'April 10, 2018&#x2014;KB4099572 Update for Windows 10 Mobile (OS Build 15254.369)'),
        'KB4134196': ('2018-05-08', '15254.401', 'May 8, 2018&#x2014;KB4134196 Update for Windows 10 Mobile (OS Build 15254.401)'),
        'KB4316692': ('2018-06-12', '15254.489', 'June 12, 2018&#x2014;KB4316692 Update for Windows 10 Mobile (OS Build 15254.489)'),
        'KB4341235': ('2018-07-10', '15254.490', 'July 10, 2018&#x2014;KB4341235 Update for Windows 10 Mobile (OS Build 15254.490)'),
        'KB4346644': ('2018-08-14', '15254.527', 'August 14, 2018&#x2014;KB4346644 Update for Windows 10 Mobile (OS Build 15254.527)'),
        'KB4459082': ('2018-09-11', '15254.530', 'September 11, 2018&#x2014;KB4459082 Update for Windows 10 Mobile (OS Build 15254.530)'),
        'KB4464853': ('2018-10-09', '15254.538', 'October 9, 2018&#x2014;KB4464853 Update for Windows 10 Mobile (OS Build 15254.538)'),
        'KB4469220': ('2018-11-13', '15254.541', 'November 13, 2018&#x2014;KB4469220 Update for Windows 10 Mobile (OS Build 15254.541)'),
        'KB4478936': ('2018-12-11', '15254.544', 'December 11, 2018&#x2014;KB4478936 Update for Windows 10 Mobile (OS Build 15254.544)'),
        'KB4483203': ('2019-01-08', '15254.547', 'January 8, 2019&#x2014;KB4483203 Update for Windows 10 Mobile (OS Build 15254.547)'),
        'KB4487695': ('2019-02-12', '15254.552', 'February 12, 2019&#x2014;KB4487695 Update for Windows 10 Mobile (OS Build 15254.552)'),
        'KB4491736': ('2019-03-12', '15254.556', 'March 12, 2019&#x2014;KB4491736 Update for Windows 10 Mobile (OS Build 15254.556)'),
        'KB4495357': ('2019-04-09', '15254.562', 'April 9, 2019&#x2014;KB4495357 Update for Windows 10 Mobile (OS Build 15254.562)'),
        'KB4500154': ('2019-05-14', '15254.566', 'May 14, 2019&#x2014;KB4500154 Update for Windows 10 Mobile (OS Build 15254.566)'),
        'KB4505390': ('2019-06-11', '15254.572', 'June 11, 2019&#x2014;KB4505390 Update for Windows 10 Mobile (OS Build 15254.572)'),
        'KB4509104': ('2019-07-09', '15254.575', 'July 9, 2019&#x2014;KB4509104 Update for Windows 10 Mobile (OS Build 15254.575)'),
        'KB4513172': ('2019-08-13', '15254.582', 'August 13, 2019&#x2014;KB4513172 Update for Windows 10 Mobile (OS Build 15254.582)'),
        'KB4518514': ('2019-09-10', '15254.587', 'September 10, 2019&#x2014;KB4518514 Update for Windows 10 Mobile (OS Build 15254.587)'),
        'KB4522809': ('2019-10-08', '15254.590', 'October 8, 2019&#x2014;KB4522809 Update for Windows 10 Mobile (OS Build 15254.590)'),
        'KB4522811': ('2019-11-12', '15254.597', 'November 12, 2019&#x2014;KB4522811 Update for Windows 10 Mobile (OS Build 15254.597)'),
        'KB4522812': ('2019-12-10', '15254.600', 'December 10, 2019&#x2014;KB4522812 Update for Windows 10 Mobile (OS Build 15254.600)'),
        'KB4535289': ('2020-01-14', '15254.603', 'January 14, 2020&#x2014;KB4535289 Update for Windows 10 Mobile (OS Build 15254.603)'),
    },
    '1803': {
        'KB4601354': ('2021-02-09', '17134.2026', 'February 9, 2021&#x2014;KB4601354 (OS Build 17134.2026)'),
    },
    '1809': {
        'KB4601345': ('2021-02-09', '17763.1757', 'February 9, 2021&#x2014;KB4601345 (OS Build 17763.1757)'),
    },
    '2004': {
        'KB4601319': ('2021-02-09', '19041.804', 'February 9, 2021&#x2014;KB4601319 (OS Builds 19041.804 and 19042.804)'),
    },
    '20H2': {
        'KB4601319': ('2021-02-09', '19041.804', 'February 9, 2021&#x2014;KB4601319 (OS Builds 19041.804 and 19042.804)'),
    },
    '11-22H2': {
        'KB5019311': ('2022-09-27', '22621.525', 'September 27, 2022&#x2014;KB5019311 (OS Build 22621.525) Out-of-band'),
    },
}


def consolidate_overlapping_updates(updates):
    seen_kbs = {}
    for windows_version in sorted(updates.keys()):
        for update_kb in list(updates[windows_version]):
            update = updates[windows_version][update_kb]

            if update_kb in seen_kbs:
                seen_windows_version, seen_update = seen_kbs[update_kb]

                assert (seen_windows_version, windows_version) in [
                    ('1903', '1909'),
                    ('2004', '20H2'),
                    ('2004', '21H1'),
                    ('2004', '21H2'),
                    ('20H2', '21H1'),
                    ('20H2', '21H2'),
                    ('20H2', '22H2'),
                    ('21H2', '22H2'),
                    ('11-22H2', '11-23H2'),
                    ('11-24H2', '11-25H2'),
                    ('11-24H2', '11-26H2'),
                    ('11-25H2', '11-26H2'),
                ], (update_kb, seen_windows_version, windows_version)

                assert update['updateUrl'] == seen_update['updateUrl']
                if update_kb not in [
                    # Different release dates:
                    # - 2004, 20H2: 2021-05-11
                    # - 21H1: 2021-05-18
                    'KB5003173',
                    # Different release dates in the release health page:
                    # - 11-24H2, 11-25H2: 2026-09-22
                    # - 11-26H2: 2026-09-29 (the 26H2 release date)
                    'KB5124010',
                ]:
                    assert update['releaseDate'] == seen_update['releaseDate']
                p = r'^\d+\.'
                assert re.sub(p, '', update['releaseVersion']) == re.sub(p, '', seen_update['releaseVersion']), (
                    update_kb, update['releaseVersion'], seen_update['releaseVersion']
                )

                if 'otherWindowsVersions' not in seen_update:
                    seen_update['otherWindowsVersions'] = []

                assert windows_version not in seen_update['otherWindowsVersions']
                seen_update['otherWindowsVersions'].append(windows_version)

                del updates[windows_version][update_kb]
                continue

            seen_kbs[update_kb] = windows_version, update

    for windows_version in list(updates.keys()):
        if len(updates[windows_version]) == 0:
            del updates[windows_version]


def get_url_with_retries(url):
    started_time = time.time()
    while True:
        try:
            response = requests.get(url)
            response.raise_for_status()
            return response
        except Exception as e:
            not_found = isinstance(e, requests.HTTPError) and e.response is not None and e.response.status_code == 404
            if not_found or time.time() - started_time > 60 * 30:
                raise
            print(f'Failed to get {url}, retrying...')
            print(f'       {e}')
            time.sleep(10)


def get_updates_from_microsoft_support_for_version(windows_major_version, url):
    html = get_url_with_retries(url).text

    navigation_p = (
        r'<div [^>]*\bid="learnRenderLeftNav"[^>]*>'
        r'([\s\S]*?)'
        r'<main [^>]*\bid="supMainContent"[^>]*>'
    )
    section_p = (
        r'<div class="learnRenderLeftNavCategoryTitle">\s*<a [^>]*>(.*?)</a>\s*</div>\s*'
        r'<ul class="learnRenderLeftNavArticles[^"]*">([\s\S]*?)</ul>'
    )
    item_anchor_p = r'<a href="([^"]*)" class="learnRenderLeftNavLink" data-bi-slot="\d+"[^>]*>'
    # Key: URL to skip, value: URL containing the same update.
    windows_update_urls_to_skip = {
        '1511': {
            '../../2016/11/november-14-2016-kb3198586-os-build-10586-682':
                '../../2016/11/november-8-2016-kb3198586-os-build-10586-679',  # KB3198586
        },
        '1607': {
            '../../2016/11/november-9-2016-kb3200970-os-build-14393-448':
                '../../2016/11/november-8-2016-kb3200970-os-build-14393-447',  # KB3200970
        },
    }

    updates_navigation_links = re.findall(navigation_p, html)
    assert len(updates_navigation_links) == 1
    updates_navigation_links = updates_navigation_links[0]

    updates_section_match = re.findall(section_p, updates_navigation_links)
    assert len(updates_section_match) > 0

    all_updates = {}
    for windows_version_title, updates_section in updates_section_match:
        if windows_major_version == 10:
            if windows_version_title == 'Windows&#xA0;10&#xA0;(initial version released July 2015) update history':
                windows_version = '1507'
            else:
                match = re.match(r'Windows 10, version (\w+)(?:(?:, Windows Server| and Windows Server).*)? update history$', windows_version_title, re.IGNORECASE)
                assert match
                windows_version = match[1]
        else:
            assert windows_major_version == 11
            if windows_version_title == 'Windows 11, version 21H2':
                windows_version = '11-21H2'
            else:
                match = re.match(r'Windows 11, version (\w+)$', windows_version_title.strip(), re.IGNORECASE)
                assert match
                windows_version = '11-' + match[1]

        assert windows_version not in all_updates

        # Specific title fixes.
        if windows_version == '11-26H1':
            updates_section = updates_section.replace('KB55134134 (OS Build 28000.3237)', 'KB5134134 (OS Build 28000.3237)')

        if windows_version == '11-24H2':
            updates_section = updates_section.replace('KB5055627(OS Build', 'KB5055627 (OS Build')

        if windows_version == '11-22H2':
            updates_section = updates_section.replace(
                '(OS Builds OS 22621.5472 and 22631.5472)',
                '(OS Builds 22621.5472 and 22631.5472)')
            # Likely a mistake, the page says build 22621.5189, and the release
            # health page says so too.
            # https://answers.microsoft.com/en-us/windows/forum/all/inconsistency-in-kb5055528-release-note-os-build/ea9d36a0-8a28-444f-819f-f50a4cd36c19
            updates_section = updates_section.replace(
                'KB5055528 (OS Builds 22621.5191 and 22631.5191)',
                'KB5055528 (OS Builds 22621.5189 and 22631.5189)')

        if windows_version == '21H2':
            # Likely a mistake, the page says build 19044.5737, and the release
            # health page says so too.
            updates_section = updates_section.replace(
                'KB5055518 (OS Builds 19044.5736 and 19045.5736)',
                'KB5055518 (OS Builds 19044.5737 and 19045.5737)')
            # Likely a mistake, the page says build 19045.7725, and the release
            # health page says so too.
            updates_section = updates_section.replace(
                'KB5122878 (OS Builds 19045.7720 and 19044.7720)',
                'KB5122878 (OS Builds 19045.7725 and 19044.7725)')

        if windows_version == '1809':
            updates_section = updates_section.replace('(OS Build OS 17763.529)', '(OS Build 17763.529)')

        if windows_version == '1607':
            updates_section = updates_section.replace(' - KB4346877', '&#x2014;KB4346877')
            updates_section = updates_section.replace('KB4025334  (', 'KB4025334 (')
            updates_section = updates_section.replace('KB 3216755', 'KB3216755')
            updates_section = updates_section.replace('September 14, 2026, 2026', 'September 14, 2026')  # KB5129239

        updates_section = re.sub(r'<a [^>]*>Windows.*? update history</a>', '', updates_section, flags=re.IGNORECASE)
        updates_section = re.sub(r'<a [^>]*>End of (service|servicing) statement</a>', '', updates_section, flags=re.IGNORECASE)

        if windows_major_version == 10:
            updates_section = re.sub(r'<a [^>]*>Windows 10 Extended Security Updates \(ESU\) program</a>', '', updates_section, flags=re.IGNORECASE)
            updates_section = re.sub(r'<a [^>]*>Support for Windows Server \d+ will end in .*?</a>', '', updates_section, flags=re.IGNORECASE)
            updates_section = re.sub(r'<a [^>]*>Extended Security Updates \(ESU\) Licensing Preparation Package for Windows 10</a>', '', updates_section, flags=re.IGNORECASE)
        elif windows_major_version == 11:
            updates_section = re.sub(r'<a [^>]*>Windows 11, version \w+\s*</a>', '', updates_section, flags=re.IGNORECASE)

        p = item_anchor_p + r'((\w+) (\d+), (\d+) ?(?:\u2014|&#x2014;|-) ?KB(\d{7})(?::? ?Windows 10, version \w+)? \(OS Builds? .+?\).*?)</a>'
        items = re.findall(p, updates_section)
        assert len(items) == len(re.findall('<a ', updates_section)), windows_version

        windows_version_updates = {}
        windows_version_update_urls = []
        for item in items:
            url, heading, month, date, year, kb_number = item

            if url in windows_update_urls_to_skip.get(windows_version, {}):
                continue

            windows_version_update_urls.append(url)

            month_num = list(calendar.month_name).index(month.capitalize())
            full_date = f'{year}-{month_num:02}-{int(date):02}'
            update_kb = 'KB' + kb_number

            match = re.search(r'\(OS Builds? ([\d\.]+)', heading)
            assert match, heading
            os_build = match[1]

            update_to_append = {
                'updateUrl': 'https://support.microsoft.com/help/' + kb_number,
                'releaseDate': full_date,
                'releaseVersion': os_build,
                'heading': heading
            }

            if update_kb in windows_version_updates:
                assert windows_version in ['1709', '1703']
                assert windows_version_updates[update_kb] == update_to_append
                continue

            windows_version_updates[update_kb] = update_to_append

        assert all(x in windows_version_update_urls for x in windows_update_urls_to_skip.get(windows_version, {}).values())

        for update_kb, (release_date, os_build, heading) in unlisted_updates.get(windows_version, {}).items():
            if update_kb not in windows_version_updates:
                windows_version_updates[update_kb] = {
                    'updateUrl': 'https://support.microsoft.com/help/' + update_kb.removeprefix('KB'),
                    'releaseDate': release_date,
                    'releaseVersion': os_build,
                    'heading': heading
                }

        all_updates[windows_version] = windows_version_updates

    # Starting with 2025-05-13, 22H2 updates are no longer listed in the 21H2
    # section, although they are still available for 21H2 as well. They are
    # still listed in both sections in the health release page, though. Add them
    # to have both sources match.
    for update_kb, update in all_updates.get('22H2', {}).items():
        if update['heading'].endswith('Preview') or update_kb in [
            'KB5063159',
            'KB5071959',
        ]:
            continue

        if update_kb not in all_updates['21H2']:
            release_date = update['releaseDate']
            assert release_date >= '2025-05-13', release_date
            all_updates['21H2'][update_kb] = update
            print(f'WARNING: Added {update_kb} to 21H2')

    return all_updates


def get_updates_from_microsoft_support():
    win10_updates = get_updates_from_microsoft_support_for_version(10, 'https://support.microsoft.com/en-us/help/4000823')
    win11_updates = get_updates_from_microsoft_support_for_version(11, 'https://support.microsoft.com/en-us/help/5006099')
    return {**win10_updates, **win11_updates}


def get_updates_from_release_health_for_version(windows_major_version, url):
    html = get_url_with_retries(url).text

    target_subtitle = f'<h2 id="windows-{windows_major_version}-release-history">Windows {windows_major_version} release history</h2>'
    index = html.find(target_subtitle)
    assert index != -1
    release_history = html[index + len(target_subtitle):]

    # Remove the hotpatch calendar section for Windows 11.
    if windows_major_version == 11:
        p = r'<h2[^>]*>.*?</h2>*'
        match = re.search(p, release_history)
        assert match
        assert match.group(0) == '<h2 id="windows-11-hotpatch-calendar">Windows 11 hotpatch calendar</h2>'
        release_history = release_history[:match.start()]

    p = (
        r'<strong>Version (\w+)(?: \(RTM\)| \(original release\))? \(OS build \d+\)</strong>'
        r'[\s\S]*?'
        r'(<table[\s\S]*?</table>)'
    )
    updates_table_match = re.findall(p, release_history)
    assert len(updates_table_match) > 0

    all_updates = {}
    for windows_version_title, updates_table in updates_table_match:
        if windows_major_version == 10:
            windows_version = windows_version_title
        else:
            windows_version = f'{windows_major_version}-{windows_version_title}'

        assert windows_version not in all_updates

        p = (
            r'<tr>\s*'
            r'<td>(.*?)</td>\s*'
            r'<td>(.*?)</td>\s*'
            r'<td>(.*?)</td>\s*'
            r'<td>(.*?)</td>\s*'
            r'<td>(.*?)</td>\s*'
            r'</tr>'
        )
        update_row_match = re.findall(p, updates_table)

        windows_version_updates = {}
        for servicing_option, update_type, availability_date, os_build, kb_article in update_row_match:
            if kb_article == '':
                continue

            match = re.match(r'<a href="([^"]*)"[^>]*>KB(\d+)</a>$', kb_article)
            assert match
            update_kb = 'KB' + match[2]
            update_url = match[1]

            # Skip bogus entry.
            if windows_version == '11-25H2' and update_kb == 'KB4321':
                continue

            # Adjust date to fix an inconsistency.
            if windows_version == '11-22H2' and update_kb == 'KB5031455':
                assert availability_date == '2023-10-26'
                availability_date = '2023-10-31'

            windows_version_updates[update_kb] = {
                'updateUrl': update_url,
                'releaseDate': availability_date,
                'releaseVersion': os_build
            }

        # A temporary fix for missing entries.
        if windows_version == '11-22H2' and 'KB5062663' not in windows_version_updates:
            windows_version_updates['KB5062663'] = {
                'updateUrl': 'https://support.microsoft.com/help/5062663',
                'releaseDate': '2025-07-22',
                'releaseVersion': '22621.5699'
            }

        if len(windows_version_updates) > 0:
            all_updates[windows_version] = windows_version_updates

    return all_updates


def get_updates_from_release_health():
    win10_updates = get_updates_from_release_health_for_version(10, 'https://docs.microsoft.com/en-us/windows/release-health/release-information')
    win11_updates = get_updates_from_release_health_for_version(11, 'https://docs.microsoft.com/en-us/windows/release-health/windows11-release-information')
    return {**win10_updates, **win11_updates}


def windows_version_updates_sanity_check(updates):
    update_kbs = {}
    update_urls = {}

    for windows_version in updates:
        for update_kb in updates[windows_version]:
            update = updates[windows_version][update_kb]
            update_url = update['updateUrl']

            update_kbs[update_kb] = update_kbs.get(update_kb, 0) + 1
            update_urls[update_url] = update_urls.get(update_url, 0) + 1

    def get_items_with_url(url):
        result = []
        for windows_version in updates:
            for update_kb in updates[windows_version]:
                update = updates[windows_version][update_kb]
                if update['updateUrl'] == url:
                    result.append((windows_version, update_kb, update))
        return result

    # Assert no two entries with the same URL.
    assert not any(x != 1 for x in update_urls.values()), [
        (x, get_items_with_url(x[0])) for x in update_urls.items() if x[1] != 1]

    def get_items_with_kb(kb):
        result = []
        for windows_version in updates:
            for update_kb in updates[windows_version]:
                if update_kb == kb:
                    update = updates[windows_version][update_kb]
                    result.append((windows_version, update_kb, update))
        return result

    # Assert no two entries with the same KB.
    assert not any(x != 1 for x in update_kbs.values()), [
        (x, get_items_with_kb(x[0])) for x in update_kbs.items() if x[1] != 1]


def merge_updates(updates_a, updates_b):
    for windows_version in updates_b:
        for update_kb in updates_b[windows_version]:
            if update_kb not in updates_a[windows_version]:
                updates_a[windows_version][update_kb] = updates_b[windows_version][update_kb]


def main():
    updates_from_microsoft_support = get_updates_from_microsoft_support()
    consolidate_overlapping_updates(updates_from_microsoft_support)
    windows_version_updates_sanity_check(updates_from_microsoft_support)

    updates_from_release_health = get_updates_from_release_health()
    consolidate_overlapping_updates(updates_from_release_health)
    windows_version_updates_sanity_check(updates_from_release_health)

    assert updates_from_microsoft_support.keys() == updates_from_release_health.keys()

    result = updates_from_microsoft_support
    merge_updates(result, updates_from_release_health)
    windows_version_updates_sanity_check(result)

    for windows_version, from_date in config.windows_versions_unsupported.items():
        if windows_version not in result:
            continue

        new_windows_version_result = {
            k: v
            for k, v in result[windows_version].items()
            if from_date is not None and v['releaseDate'] < from_date
        }

        if new_windows_version_result:
            result[windows_version] = new_windows_version_result
        else:
            del result[windows_version]

    with open(config.out_path.joinpath('updates.json'), 'w') as f:
        json.dump(result, f, indent=4, sort_keys=True)


if __name__ == '__main__':
    main()
