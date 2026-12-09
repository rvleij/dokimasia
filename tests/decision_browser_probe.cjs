// Optional browser acceptance probe (Playwright only in the test environment).
// Args: fixture HTTP port, comma-separated fixture IDs, screenshot directory.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');

async function main() {
    const [port, ids, output] = process.argv.slice(2);
    assert.match(port, /^\d+$/);
    const base = `http://127.0.0.1:${port}`;
    const [desktop, mobile, noscript] = ids.split(',');
    const browser = await chromium.launch({ executablePath: process.env.DOKIMASIA_TEST_CHROMIUM,
        args: ['--no-sandbox', '--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'] });
    console.log('Chromium ' + browser.version());
    try {
        async function navigation(page, width) {
            const nav = page.getByRole('navigation', {name: 'Portaal'});
            const overview = nav.getByRole('link', {name: 'Overzicht', exact: true});
            await overview.focus();
            const geometry = await nav.evaluate(el => ({
                scroll: document.documentElement.scrollWidth,
                active: el.querySelectorAll('[aria-current="page"]').length,
                top: el.getBoundingClientRect().top + scrollY,
                hit: [...el.querySelectorAll('a')].map(a => [a.offsetWidth, a.offsetHeight]),
                focus: [...el.querySelectorAll('a')].filter(a => a.matches(':focus-visible'))
                    .map(a => [getComputedStyle(a).outlineStyle, getComputedStyle(a).outlineWidth]),
            }));
            assert.equal(geometry.scroll, width);
            assert.equal(geometry.active, 1);
            assert.ok(geometry.hit.every(([w, h]) => w >= 44 && h >= 44));
            assert.deepEqual(geometry.focus, [['solid', '3px']]);
            await overview.blur();
            return geometry;
        }
        async function setup(id, width, height, javaScriptEnabled = true) {
            const path = `/decisions/${id}`;
            const context = await browser.newContext({ viewport: { width, height }, javaScriptEnabled,
                                                       isMobile: width === 390, hasTouch: width === 390 });
            await context.route('**/*', route => route.request().url().startsWith(base + '/')
                ? route.continue() : route.abort());
            const page = await context.newPage();
            const requests = [];
            page.on('request', req => requests.push(`${req.method()} ${new URL(req.url()).pathname}${new URL(req.url()).search}`));
            await page.goto(base);
            const dashboard = await page.evaluate(() => ({ width: innerWidth,
                scroll: document.documentElement.scrollWidth,
                columns: getComputedStyle(document.querySelector('.status-grid')).gridTemplateColumns.split(' ').length,
                hit: [...document.querySelectorAll('a, summary')].map(a => [a.offsetWidth, a.offsetHeight]),
            }));
            assert.equal(dashboard.width, width);
            assert.equal(dashboard.scroll, width);
            assert.equal(dashboard.columns, width === 390 ? 2 : 4);
            assert.ok(dashboard.hit.every(([w, h]) => w >= 44 && h >= 44));
            if (javaScriptEnabled) {
                await page.getByText('Dagcijfers', {exact: true}).click();
                assert.equal(await page.locator('table tbody tr:visible').count(), 14);
                await page.getByText('Dagcijfers', {exact: true}).click();
                await page.getByRole('link', {name: 'Child1', exact: true}).click();
                await page.getByRole('link', {name: 'Onderzoeken', exact: true}).click();
                assert.equal(new URL(page.url()).searchParams.get('mailbox'), 'child1');
                await page.locator('summary').filter({hasText: 'TEST zonder kaart'}).click();
                await page.getByText('TEST uitkomst').waitFor();
                await page.getByLabel('Alleen onterecht beoordeeld').check();
                await page.getByRole('button', {name: 'Filter'}).click();
                await page.getByText('Geen onderzoeken voor deze selectie.').waitFor();
                await page.getByRole('link', {name: 'Overzicht', exact: true}).click();
                assert.equal(new URL(page.url()).searchParams.get('mailbox'), 'child1');
                if (width === 390) {
                    await page.addStyleTag({content: 'html{font-size:200%}'});
                    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
                    await page.reload();
                }
            }
            const overviewNav = await navigation(page, width);
            if (javaScriptEnabled) await page.screenshot({ path: `${output}/${width}-overzicht.png` });
            const row = page.locator(`section[aria-labelledby="pending"] a[href^="${path}?"]`);
            const detail = await row.getAttribute('href');
            if (width === 390) await row.tap();
            else {
                await row.focus();
                assert.equal(await row.evaluate(a => getComputedStyle(a).outlineWidth), '3px');
                await page.keyboard.press('Enter');
            }
            await page.waitForURL(base + detail);
            const detailNav = await navigation(page, width);
            assert.equal(detailNav.top, overviewNav.top);
            const choices = page.locator('a[data-choice]');
            assert.deepEqual(await choices.evaluateAll(links => links.map(a => [a.dataset.choice,
                new URL(a.href).searchParams.get('confirm'), a.hasAttribute('disabled') || a.hasAttribute('aria-disabled')])),
            ['review_spam', 'review_valid', 'review_self'].map(choice => [choice, choice, false]));
            if (javaScriptEnabled) await page.screenshot({ path: `${output}/${width}-detail.png` });
            const back = page.getByRole('link', {name: 'Terug naar Overzicht'});
            const returnURL = javaScriptEnabled ? '/?mailbox=child1#pending' : '/#pending';
            await back.click();
            await page.waitForURL(base + returnURL);
            assert.equal(await page.locator(':target').getAttribute('id'), 'pending');
            await row.click();
            await page.waitForURL(base + detail);
            return { context, page, requests, path, detail, overviewNav, detailNav };
        }
        async function submit(page, path, button) {
            const redirected = page.waitForResponse(res => res.request().method() === 'POST' &&
                res.url() === base + path + '/answer');
            await button.click();
            const res = await redirected;
            assert.equal(res.status(), 303);
            assert.equal((await res.allHeaders()).location, path);
            await page.waitForURL(base + path);
            await page.getByRole('heading', {name: 'Ontvangstbewijs'}).waitFor();
            assert.equal(await page.locator('.outcome').count(), 1);
            assert.equal(await page.getByRole('heading', {name: 'Jouw keuze'}).count(), 0);
        }
        async function back(page, path) {
            await page.getByRole('link', {name: 'Overzicht', exact: true}).click();
            await page.waitForURL(`${base}/#receipts`);
            assert.equal(await page.locator(`section[aria-labelledby="pending"] a[href^="${path}?"]`).count(), 0);
        }
        for (const [name, id, width, height, action] of [
            ['desktop', desktop, 1280, 900, 'review_spam'], ['mobile', mobile, 390, 844, 'review_valid'],
        ]) {
            const { context, page, path, detail, requests, overviewNav, detailNav } = await setup(id, width, height);
            const opener = page.locator(`a[data-choice="${action}"]`);
            const dialog = page.getByRole('dialog', { name: /Bevestig je keuze over/ });
            const cancel = dialog.getByRole('button', { name: 'Annuleren' });
            const proceed = dialog.getByRole('button', { name: 'Bevestig keuze' });
            await page.locator(`a[data-choice="${action}"][aria-haspopup="dialog"]`).waitFor();
            const countBefore = requests.length;
            await opener.click();
            await dialog.waitFor();
            assert.equal(await dialog.locator('#confirm-summary').textContent(), await opener.getAttribute('data-summary'));
            assert.equal(await dialog.getAttribute('aria-modal'), 'true');
            assert.equal(page.url(), base + detail);
            await page.keyboard.press('Shift+Tab');
            assert.equal(await page.evaluate(() => document.activeElement.id), 'submit-choice');
            await page.keyboard.press('Tab');
            assert.equal(await page.evaluate(() => document.activeElement.id), 'cancel-choice');
            await page.keyboard.press('Escape');
            await dialog.waitFor({state:'hidden'});
            await page.waitForFunction(choice => document.activeElement.dataset.choice === choice, action);
            await opener.click();
            await cancel.click();
            await dialog.waitFor({state:'hidden'});
            await page.waitForFunction(choice => document.activeElement.dataset.choice === choice, action);
            assert.deepEqual(requests.slice(countBefore), []);
            await opener.click();
            const geometry = await dialog.evaluate(el => {
                const {left, right} = el.getBoundingClientRect();
                return {left, right, viewport: innerWidth, document: document.documentElement.scrollWidth,
                    dialog: [el.clientWidth, el.scrollWidth],
                    buttons: [...el.querySelectorAll('button')].map(button => button.getBoundingClientRect().height)};
            });
            assert.equal(geometry.viewport, width);
            assert.equal(geometry.document, width);
            assert.ok(geometry.left >= 0 && geometry.right <= width);
            assert.equal(geometry.dialog[0], geometry.dialog[1]);
            assert.ok(geometry.buttons.every(h => h >= 44));
            await page.screenshot({ path: `${output}/${name}-popup.png` });
            await submit(page, path, proceed);
            assert.match(await page.locator('.outcome').innerText(), /Oordeel opgeslagen/);
            const receiptNav = await navigation(page, width);
            assert.equal(receiptNav.top, overviewNav.top);
            await page.screenshot({ path: `${output}/${width}-ontvangstbewijs.png` });
            await back(page, path);
            assert.deepEqual(requests.filter(r => r.startsWith('POST')), [`POST ${path}/answer`]);
            assert.ok(!requests.some(r => r.includes('?confirm=')));
            console.log(JSON.stringify({ name, geometry, overviewNav, detailNav, receiptNav,
                cancelRequests: 0, escapeRequests: 0, requests, post: 303 }));
            await context.close();
        }
        const {page, path, requests} = await setup(noscript, 390, 844, false);
        await page.getByRole('link', {name: 'Doe niets, ik handel het zelf af'}).click();
        assert.equal(page.url(), `${base}${path}?confirm=review_self&from=pending`);
        await page.getByRole('heading', { name: 'Keuze bevestigen' }).waitFor();
        await submit(page, path, page.getByRole('button', { name: 'Bevestig keuze' }));
        assert.match(await page.locator('.outcome').innerText(), /Keuze opgeslagen/);
        await back(page, path);
        console.log(JSON.stringify({ name: 'no-js', requests, post: 303 }));
    } finally {
        await browser.close();
    }
}
main().catch(err => { console.error(err); process.exitCode = 1; });
