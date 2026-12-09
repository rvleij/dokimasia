(() => {
    const dialog = document.getElementById('confirm-choice');
    if (!dialog || typeof dialog.showModal !== 'function') return;
    const cancel = document.getElementById('cancel-choice');
    const proceed = document.getElementById('submit-choice');
    const summary = document.getElementById('confirm-summary');
    const basis = document.getElementById('confirm-basis');
    let opener;

    for (const link of document.querySelectorAll('a[data-choice]')) {
        link.setAttribute('aria-haspopup', 'dialog');
        link.addEventListener('click', event => {
            if (event.defaultPrevented || event.button !== 0 || event.altKey ||
                event.ctrlKey || event.metaKey || event.shiftKey) return;
            proceed.value = link.dataset.choice;
            basis.value = link.dataset.basis;
            summary.textContent = link.dataset.summary;
            dialog.showModal();
            opener = link;
            event.preventDefault();
        });
    }
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => opener?.focus());
    // showModal makes the background inert; wrap the two keyboard stops as well.
    dialog.addEventListener('keydown', event => {
        if (event.key !== 'Tab') return;
        const from = event.shiftKey ? cancel : proceed;
        if (document.activeElement === from) {
            event.preventDefault();
            (event.shiftKey ? proceed : cancel).focus();
        }
    });
})();
