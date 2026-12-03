/* The same player runs from a local workshop ZIP and the installed PWA. */
function setupCardPlayback({getCard, advance}) {
  const element = id => document.getElementById(id);
  const reader = element('readAloud');
  const automatic = element('autoAdvance');
  const intervalInput = element('advanceSeconds');
  const message = element('playbackMessage');
  const synth = window.speechSynthesis;
  const storageKey = 'edustar-card-interval-v1';
  const defaultSeconds = Number(intervalInput.defaultValue);
  let seconds = defaultSeconds;
  let advanceTimer, speechTimer, utterance, lastCardKey;
  let delayElapsed = false;
  let away = false;
  let paused = true;

  function validSeconds(value) {
    return Number.isInteger(value) && value >= 1 && value <= 300;
  }

  try {
    const stored = Number(localStorage.getItem(storageKey));
    if (validSeconds(stored)) seconds = stored;
  } catch { /* Storage is optional during an offline workshop. */ }
  intervalInput.value = seconds;
  reader.checked = automatic.checked = false;
  if (!synth || typeof window.SpeechSynthesisUtterance !== 'function') {
    reader.disabled = true;
    message.textContent = '이 브라우저에서는 음성 읽기를 지원하지 않습니다.';
  }

  function blocked() {
    return away || document.hidden || !!document.querySelector('dialog[open]');
  }

  function updateLiveRegion() {
    element('card').setAttribute('aria-live', reader.checked || automatic.checked ? 'off' : 'polite');
  }

  function stopSpeech() {
    clearTimeout(speechTimer);
    if (!utterance) return;
    const previous = utterance;
    utterance = null;
    previous.onstart = previous.onend = previous.onerror = null;
    synth.cancel();
  }

  function advanceIfReady() {
    if (!delayElapsed || !automatic.checked || utterance || blocked()) return;
    delayElapsed = false;
    if (getCard().last) {
      automatic.checked = false;
      updateLiveRegion();
      return;
    }
    advance();
  }

  function restartClock() {
    clearTimeout(advanceTimer);
    delayElapsed = false;
    if (!automatic.checked || blocked()) return;
    advanceTimer = setTimeout(() => {
      delayElapsed = true;
      advanceIfReady();
    }, seconds * 1000);
  }

  function readCard() {
    stopSpeech();
    if (!reader.checked || blocked()) return;
    const {item} = getCard();
    const period = String(item.period || '').replace(/^(\d{4})$/, '$1년')
      .replace(/^(\d{4})\s*[~–-]\s*(\d{4})$/, '$1년부터 $2년까지');
    const text = [item.title, period, item.description].filter(Boolean).join('. ');
    // Some phone voices reject long utterances. Split at punctuation or word boundaries.
    const chunks = (text.match(/[^.!?。！？\n]{1,110}(?:[.!?。！？]+|\s+|$)|[^.!?。！？\n]{1,110}[.!?。！？]*/gu) || []).map(part => part.trim()).filter(Boolean);
    let position = 0;

    function fail(part) {
      if (utterance !== part) return;
      stopSpeech();
      reader.checked = false;
      updateLiveRegion();
      message.textContent = '음성을 재생할 수 없습니다. 기기의 한국어 음성 설정을 확인한 뒤 읽어주기를 다시 켜 주세요.';
      advanceIfReady();
    }

    function speakNext() {
      if (blocked() || !reader.checked) return;
      const words = chunks[position++];
      if (!words) { advanceIfReady(); return; }
      const part = new SpeechSynthesisUtterance(words);
      utterance = part;
      part.lang = 'ko-KR';
      try {
        const voices = synth.getVoices().filter(voice => /^ko(?:[-_]|$)/i.test(voice.lang));
        const voice = voices.find(voice => voice.localService) || voices[0];
        if (voice) part.voice = voice;
        part.onstart = () => {
          if (utterance !== part) return;
          clearTimeout(speechTimer);
          speechTimer = setTimeout(() => fail(part), Math.max(30000, words.length * 500));
        };
        part.onend = () => {
          if (utterance !== part) return;
          clearTimeout(speechTimer);
          utterance = null;
          speakNext();
        };
        part.onerror = () => fail(part);
        speechTimer = setTimeout(() => fail(part), 15000);
        synth.speak(part);
      } catch { fail(part); }
    }
    speakNext();
  }

  function resetCard() {
    restartClock();
    readCard();
  }

  function cardChanged(replay = false) {
    const {mode, item} = getCard();
    const key = JSON.stringify([mode, item.id, item.title, item.period, item.description]);
    if (!replay && lastCardKey === key) return;
    lastCardKey = key;
    resetCard();
  }

  function syncPause() {
    const next = blocked();
    if (paused === next) return;
    paused = next;
    resetCard();
  }

  reader.addEventListener('change', () => {
    message.textContent = '';
    updateLiveRegion();
    readCard();
    advanceIfReady();
  });
  automatic.addEventListener('change', () => {
    updateLiveRegion();
    restartClock();
  });
  function setSeconds(commit) {
    let value = intervalInput.valueAsNumber;
    if (!validSeconds(value)) {
      if (!commit) return;
      value = Number.isFinite(value) ? Math.min(300, Math.max(1, Math.round(value))) : seconds;
    }
    if (commit) intervalInput.value = value;
    if (seconds === value) return;
    seconds = value;
    try { localStorage.setItem(storageKey, String(seconds)); } catch { /* Optional. */ }
    restartClock();
  }
  intervalInput.addEventListener('input', () => setSeconds(false));
  intervalInput.addEventListener('change', () => setSeconds(true));
  intervalInput.addEventListener('blur', () => setSeconds(true));

  const dialogs = new MutationObserver(syncPause);
  document.querySelectorAll('dialog').forEach(dialog => dialogs.observe(dialog, {attributes:true, attributeFilter:['open']}));
  document.addEventListener('visibilitychange', syncPause);
  window.addEventListener('pagehide', () => { away = true; syncPause(); });
  window.addEventListener('pageshow', () => { away = false; syncPause(); });
  paused = blocked();
  return {cardChanged};
}
