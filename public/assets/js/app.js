(function() {
	const TARGET_URL = 'https://login.ufpicafs.ufpi.br:6082/php/uid.php?vsys=1&rule=0&url=http://conecta.ufpi.br%2f';

	const goBtn = document.getElementById('go');
	const copyBtn = document.getElementById('copy');
	const rawLink = document.getElementById('rawLink');
	const urlCode = document.getElementById('urlCode');
	const status = document.getElementById('status');
	const countdown = document.getElementById('countdown');

	let seconds = 5;

	function setStatus(type, message) {
		if (!status) return;
		status.classList.remove('ok', 'error');
		if (type) status.classList.add(type);
		var span = status.querySelector('span');
		if (span) span.innerHTML = message;
	}

	function openPortal() {
		try {
			window.location.assign(TARGET_URL);
		} catch (e) {
			window.location.href = TARGET_URL;
		}
	}

	function startCountdown() {
		var hardFallback = setTimeout(function() {
			setStatus('ok', 'Abrindo o portal…');
			openPortal();
		}, 6000);

		if (!countdown) {
			return setTimeout(function() {
				setStatus('ok', 'Abrindo o portal…');
				openPortal();
			}, 1500);
		}

		countdown.textContent = String(seconds);
		var timer = setInterval(function() {
			seconds -= 1;
			if (countdown) countdown.textContent = String(seconds);
			if (seconds <= 0) {
				clearInterval(timer);
				clearTimeout(hardFallback);
				setStatus('ok', 'Abrindo o portal de autenticação…');
				openPortal();
			}
		}, 1000);
	}

	function copyToClipboard(text) {
		if (navigator.clipboard && navigator.clipboard.writeText) {
			return navigator.clipboard.writeText(text);
		}
		const textarea = document.createElement('textarea');
		textarea.value = text;
		textarea.style.position = 'fixed';
		textarea.style.left = '-9999px';
		document.body.appendChild(textarea);
		textarea.focus();
		textarea.select();
		return new Promise(function(resolve, reject) {
			try {
				const successful = document.execCommand('copy');
				document.body.removeChild(textarea);
				successful ? resolve() : reject(new Error('copy failed'));
			} catch (err) {
				document.body.removeChild(textarea);
				reject(err);
			}
		});
	}

	if (rawLink) {
		rawLink.href = TARGET_URL;
		rawLink.setAttribute('title', TARGET_URL);
	}
	if (urlCode) urlCode.textContent = TARGET_URL;

	if (goBtn) {
		goBtn.addEventListener('click', function() {
			setStatus('ok', 'Abrindo o portal de autenticação…');
			openPortal();
		});
	}

	if (copyBtn) {
		copyBtn.addEventListener('click', function() {
			copyToClipboard(TARGET_URL)
				.then(function() { setStatus('ok', 'Link copiado para a área de transferência.'); })
				.catch(function() { setStatus('error', 'Não foi possível copiar. Copie manualmente o link abaixo.'); });
		});
	}

	try { startCountdown(); }
	catch (e) { setStatus('error', 'Falha no redirecionamento automático. Use os botões abaixo.'); }
})();
