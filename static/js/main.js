/* ─────────────────────────────────────────────────────────────────────────
   VVP Campus Lost & Found – Interactions & Transitions
   1. Auto-dismiss flash messages
   2. Origin-aware menu helpers (CSS-animated)
   3. Tab Pill Glide on main navbar
   4. Hold to Confirm on resolve/destructive actions
   5. Magnetic Button hover pull on primary CTAs
   6. Button to Progress morph on form submissions
   7. Skeleton Handoff shimmer overlay during navigation / search
   8. Search Expand live feedback
───────────────────────────────────────────────────────────────────────── */

(function () {
  const prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
  }

  document.addEventListener('DOMContentLoaded', function () {
    // 0. Safe avatar fallback handler (no inline onerror XSS sink)
    document.querySelectorAll('img[data-avatar-fallback]').forEach(function (img) {
      img.addEventListener('error', function () {
        if (img.dataset.fallbackApplied) return;
        img.dataset.fallbackApplied = '1';
        const name = img.getAttribute('data-avatar-fallback') || 'User';
        img.src = 'https://ui-avatars.com/api/?name=' + encodeURIComponent(name) + '&background=random';
      });
    });

    // 1. Auto-dismiss flash messages after 4.5 seconds
    document.querySelectorAll('.flash-msg').forEach(function (el) {
      setTimeout(function () {
        el.style.transition = 'opacity 0.45s ease, transform 0.45s ease';
        el.style.opacity = '0';
        el.style.transform = 'translateY(-6px)';
        setTimeout(function () { el.remove(); }, 460);
      }, 4500);
    });

    // 2. Tab Pill Glide inside .nav-center
    initTabPillGlide();

    // 3. Hold to Confirm buttons/links
    initHoldToConfirm();

    // 4. Magnetic buttons
    if (!prefersReducedMotion) {
      initMagneticButtons();
    }

    // 5. Button to Progress on POST form submissions
    initButtonToProgress();

    // 6. Search Expand + Skeleton Handoff on search/nav transitions
    initSearchExpand();
    initSkeletonHandoff();

    // 7. Interactive Image Crop/Adjust/Resize + Blurred-Background Photo Lightbox
    initImageCropper();
    initPhotoLightbox();
  });

  // Always clear skeleton overlay when returning via browser Back/Forward cache
  window.addEventListener('pageshow', function () {
    hideSkeletonOverlay();
    document.querySelectorAll('.btn-is-progress').forEach(function (btn) {
      btn.classList.remove('btn-is-progress');
      btn.removeAttribute('disabled');
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
    });
  });

  /* ── Tab Pill Glide ──────────────────────────────────────────────────── */
  function initTabPillGlide() {
    const nav = document.querySelector('.nav-center');
    if (!nav) return;
    const items = Array.from(nav.querySelectorAll(':scope > .nav-link, :scope > .report-menu-wrapper > .nav-link'));
    if (!items.length) return;

    const pill = document.createElement('span');
    pill.className = 'nav-glide-pill';
    pill.setAttribute('aria-hidden', 'true');
    nav.style.position = 'relative';
    nav.insertBefore(pill, nav.firstChild);

    function moveTo(el, instant) {
      if (!el) {
        pill.style.opacity = '0';
        return;
      }
      const navRect = nav.getBoundingClientRect();
      const elRect = el.getBoundingClientRect();
      if (instant) pill.style.transition = 'none';
      pill.style.width = elRect.width + 'px';
      pill.style.height = elRect.height + 'px';
      pill.style.transform = 'translate(' + (elRect.left - navRect.left) + 'px, ' + (elRect.top - navRect.top) + 'px)';
      pill.style.opacity = '1';
      if (instant) {
        void pill.offsetWidth;
        pill.style.transition = '';
      }
    }

    const activeEl = items.find(function (i) { return i.classList.contains('active'); }) || null;
    if (activeEl) {
      moveTo(activeEl, true);
      nav.classList.add('has-glide-pill');
    }

    items.forEach(function (item) {
      item.addEventListener('mouseenter', function () { moveTo(item, false); });
      item.addEventListener('focus', function () { moveTo(item, false); });
    });

    nav.addEventListener('mouseleave', function () {
      if (activeEl) moveTo(activeEl, false);
      else pill.style.opacity = '0';
    });

    window.addEventListener('resize', function () {
      if (activeEl) moveTo(activeEl, true);
    });
  }

  /* ── Hold to Confirm ─────────────────────────────────────────────────── */
  function initHoldToConfirm() {
    const HOLD_DURATION = 1100; // ms

    document.querySelectorAll('[data-hold-confirm]').forEach(function (el) {
      if (el.dataset.holdInit) return;
      el.dataset.holdInit = '1';

      const defaultLabel = el.textContent.trim();
      const holdLabel = el.getAttribute('data-hold-label') || 'Hold to confirm';
      el.classList.add('hold-confirm-btn');
      el.setAttribute('title', 'Press and hold for 1 second to confirm');
      el.textContent = '';
      const fill = document.createElement('span');
      fill.className = 'hold-fill';
      fill.setAttribute('aria-hidden', 'true');
      const text = document.createElement('span');
      text.className = 'hold-text';
      text.textContent = defaultLabel;
      el.appendChild(fill);
      el.appendChild(text);
      let timer = null;
      let startTime = 0;
      let raf = null;
      let completed = false;

      // Prevent plain instant click navigation
      el.addEventListener('click', function (e) {
        if (!completed) e.preventDefault();
      });

      function tick() {
        const elapsed = Date.now() - startTime;
        const pct = Math.min(100, (elapsed / HOLD_DURATION) * 100);
        fill.style.width = pct + '%';
        if (pct < 100 && timer) {
          raf = requestAnimationFrame(tick);
        }
      }

      function startHold(e) {
        if (e.type === 'mousedown' && e.button !== 0) return;
        if (e.type === 'keydown' && e.key !== ' ' && e.key !== 'Enter') return;
        if (e.type === 'keydown') e.preventDefault();
        if (completed || timer) return;

        el.classList.add('is-holding');
        text.textContent = holdLabel + '…';
        startTime = Date.now();
        raf = requestAnimationFrame(tick);

        timer = setTimeout(function () {
          completed = true;
          clearTimeout(timer);
          timer = null;
          cancelAnimationFrame(raf);
          fill.style.width = '100%';
          el.classList.remove('is-holding');
          el.classList.add('is-confirmed');
          text.textContent = 'Confirmed ✓';

          const href = el.getAttribute('href');
          if (href && el.getAttribute('data-hold-method') === 'POST') {
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = href;
            const csrf = document.createElement('input');
            csrf.type = 'hidden';
            csrf.name = 'csrf_token';
            csrf.value = getCsrfToken();
            form.appendChild(csrf);
            document.body.appendChild(form);
            form.submit();
          } else if (href) {
            window.location.href = href;
          } else if (el.form) {
            el.form.submit();
          }
        }, HOLD_DURATION);
      }

      function cancelHold() {
        if (completed) return;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (raf) {
          cancelAnimationFrame(raf);
          raf = null;
        }
        fill.style.width = '0%';
        el.classList.remove('is-holding');
        text.textContent = defaultLabel;
      }

      el.addEventListener('mousedown', startHold);
      el.addEventListener('touchstart', startHold, { passive: true });
      el.addEventListener('keydown', startHold);
      el.addEventListener('mouseup', cancelHold);
      el.addEventListener('mouseleave', cancelHold);
      el.addEventListener('touchend', cancelHold);
      el.addEventListener('touchcancel', cancelHold);
      el.addEventListener('keyup', cancelHold);
      el.addEventListener('blur', cancelHold);
    });
  }

  /* ── Magnetic Buttons ────────────────────────────────────────────────── */
  function initMagneticButtons() {
    const selectors = '.magnetic-btn, .banner-actions .btn, .form-actions .btn-primary, .form-actions .btn-danger';
    document.querySelectorAll(selectors).forEach(function (btn) {
      btn.classList.add('magnetic-target');
      btn.addEventListener('mousemove', function (e) {
        const rect = btn.getBoundingClientRect();
        const x = (e.clientX - rect.left - rect.width / 2) * 0.22;
        const y = (e.clientY - rect.top - rect.height / 2) * 0.28;
        btn.style.transform = 'translate3d(' + x.toFixed(1) + 'px, ' + y.toFixed(1) + 'px, 0)';
      });
      btn.addEventListener('mouseleave', function () {
        btn.style.transform = 'translate3d(0, 0, 0)';
      });
    });
  }

  /* ── Button to Progress ──────────────────────────────────────────────── */
  function initButtonToProgress() {
    document.querySelectorAll('form[method="POST"], form[method="post"]').forEach(function (form) {
      form.addEventListener('submit', function () {
        if (!form.checkValidity()) return;
        const btn = form.querySelector('button[type="submit"]');
        if (!btn || btn.classList.contains('btn-is-progress')) return;
        btn.dataset.origLabel = btn.textContent.trim();
        btn.classList.add('btn-is-progress');
        const loadingText = btn.getAttribute('data-loading-text') || 'Processing…';
        btn.textContent = '';
        const spinner = document.createElement('span');
        spinner.className = 'btn-spinner';
        spinner.setAttribute('aria-hidden', 'true');
        const labelSpan = document.createElement('span');
        labelSpan.textContent = loadingText;
        btn.appendChild(spinner);
        btn.appendChild(labelSpan);
        setTimeout(function () { btn.disabled = true; }, 10);
      });
    });
  }

  /* ── Search Expand ───────────────────────────────────────────────────── */
  function initSearchExpand() {
    const quickInput = document.querySelector('.quick-search-form .search-input');
    const quickBox = document.querySelector('.quick-search-box');
    if (quickInput && quickBox) {
      quickInput.addEventListener('focus', function () { quickBox.classList.add('search-expanded'); });
      quickInput.addEventListener('blur', function () { quickBox.classList.remove('search-expanded'); });

      let debounceTimer;
      quickInput.addEventListener('input', function () {
        clearTimeout(debounceTimer);
        const q = this.value.trim();
        if (q.length < 2) return;
        debounceTimer = setTimeout(function () {
          fetch('/api/search?q=' + encodeURIComponent(q))
            .then(function (res) { return res.ok ? res.json() : null; })
            .catch(function () {});
        }, 350);
      });
    }

    const fullInput = document.querySelector('.search-input-large');
    const fullPanel = document.querySelector('.search-panel');
    if (fullInput && fullPanel) {
      fullInput.addEventListener('focus', function () { fullPanel.classList.add('search-expanded'); });
      fullInput.addEventListener('blur', function () { fullPanel.classList.remove('search-expanded'); });
    }
  }

  /* ── Skeleton Handoff Overlay ────────────────────────────────────────── */
  function showSkeletonOverlay() {
    if (prefersReducedMotion) return;
    let overlay = document.getElementById('skeletonHandoffOverlay');
    if (!overlay) {
      overlay = document.createElement('div');
      overlay.id = 'skeletonHandoffOverlay';
      overlay.className = 'skeleton-handoff';
      overlay.setAttribute('aria-hidden', 'true');
      overlay.innerHTML =
        '<div class="skeleton-container">' +
          '<div class="skel-bar skel-title"></div>' +
          '<div class="skel-row">' +
            '<div class="skel-card"></div>' +
            '<div class="skel-card"></div>' +
            '<div class="skel-card"></div>' +
          '</div>' +
          '<div class="skel-panel"></div>' +
        '</div>';
      document.body.appendChild(overlay);
    }
    requestAnimationFrame(function () { overlay.classList.add('active'); });
  }

  function hideSkeletonOverlay() {
    const overlay = document.getElementById('skeletonHandoffOverlay');
    if (overlay) overlay.classList.remove('active');
  }

  function initSkeletonHandoff() {
    // Trigger subtle skeleton shimmer when submitting GET search forms
    document.querySelectorAll('.quick-search-form, .search-form-full').forEach(function (f) {
      f.addEventListener('submit', function () { showSkeletonOverlay(); });
    });
    // Trigger on primary internal page links (not dropdown toggles, anchors, tel/mailto, or hold-confirm)
    document.querySelectorAll('.nav-center a.nav-link, .report-dropdown a, a.notif-link-row, a.chat-item').forEach(function (link) {
      link.addEventListener('click', function (e) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
        const href = link.getAttribute('href') || '';
        if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) return;
        showSkeletonOverlay();
      });
    });
  }

  /* ── Interactive Image Crop / Adjust / Resize Modal (HTML5 Canvas) ───── */
  function initImageCropper() {
    const modal = document.getElementById('imageCropModal');
    const canvas = document.getElementById('cropCanvas');
    const stage = document.getElementById('cropStage');
    const guide = document.getElementById('cropGuide');
    const aspectRow = document.getElementById('cropAspectRow');
    const zoomSlider = document.getElementById('cropZoomSlider');
    const zoomVal = document.getElementById('cropZoomVal');
    const sizeHint = document.getElementById('cropSizeHint');
    const rotateBtn = document.getElementById('cropRotateBtn');
    const resetBtn = document.getElementById('cropResetBtn');
    const applyBtn = document.getElementById('cropApplyBtn');
    const cancelBtn = document.getElementById('cropCancelBtn');
    const cancelX = document.getElementById('cropCancelX');
    if (!modal || !canvas || !stage) return;

    const ctx = canvas.getContext('2d');
    let activeInput = null;
    let activeMode = 'item';
    let loadedImg = null;
    let activeRatio = 1; // 0 = original aspect
    let zoom = 1;
    let rotation = 0; // degrees (0, 90, 180, 270)
    let offsetX = 0;
    let offsetY = 0;
    let isDragging = false;
    let dragStartX = 0;
    let dragStartY = 0;
    let dragBaseX = 0;
    let dragBaseY = 0;
    let bypassChange = false;

    function getRotatedDims() {
      if (!loadedImg) return { w: 1, h: 1 };
      const swapped = (rotation % 180) !== 0;
      return {
        w: swapped ? loadedImg.naturalHeight : loadedImg.naturalWidth,
        h: swapped ? loadedImg.naturalWidth : loadedImg.naturalHeight
      };
    }

    function computeCanvasDims() {
      const maxStageW = Math.min(440, Math.max(260, window.innerWidth - 88));
      const maxStageH = 310;
      const rd = getRotatedDims();
      const targetRatio = activeRatio > 0 ? activeRatio : (rd.w / rd.h);
      let cw = maxStageW;
      let ch = cw / targetRatio;
      if (ch > maxStageH) {
        ch = maxStageH;
        cw = ch * targetRatio;
      }
      return { cw: Math.round(cw), ch: Math.round(ch) };
    }

    function getBaseScale(cw, ch) {
      const rd = getRotatedDims();
      return Math.max(cw / rd.w, ch / rd.h);
    }

    function clampOffsets(cw, ch, scale) {
      const rd = getRotatedDims();
      const maxX = Math.max(0, (rd.w * scale - cw) / 2);
      const maxY = Math.max(0, (rd.h * scale - ch) / 2);
      offsetX = Math.max(-maxX, Math.min(maxX, offsetX));
      offsetY = Math.max(-maxY, Math.min(maxY, offsetY));
    }

    function renderCrop() {
      if (!loadedImg) return;
      const dims = computeCanvasDims();
      canvas.width = dims.cw;
      canvas.height = dims.ch;
      const baseScale = getBaseScale(dims.cw, dims.ch);
      const scale = baseScale * zoom;
      clampOffsets(dims.cw, dims.ch, scale);

      ctx.fillStyle = '#0f172a';
      ctx.fillRect(0, 0, dims.cw, dims.ch);
      ctx.save();
      ctx.translate(dims.cw / 2 + offsetX, dims.ch / 2 + offsetY);
      ctx.rotate((rotation * Math.PI) / 180);
      ctx.scale(scale, scale);
      ctx.drawImage(loadedImg, -loadedImg.naturalWidth / 2, -loadedImg.naturalHeight / 2);
      ctx.restore();

      const outDim = activeMode === 'profile' ? '512×512 px' : 'max 1200 px';
      sizeHint.textContent = 'Drag to reposition · Scroll/slide to zoom · Output ' + outDim;
      zoomVal.textContent = zoom.toFixed(1) + '×';
    }

    function resetTransform() {
      zoom = 1;
      rotation = 0;
      offsetX = 0;
      offsetY = 0;
      zoomSlider.value = '1';
      renderCrop();
    }

    function closeCrop(clearInput) {
      modal.hidden = true;
      if (clearInput && activeInput) {
        bypassChange = true;
        activeInput.value = '';
        bypassChange = false;
      }
      loadedImg = null;
      activeInput = null;
    }

    function openCrop(input, file) {
      activeInput = input;
      activeMode = input.getAttribute('data-crop') || 'item';
      activeRatio = activeMode === 'profile' ? 1 : 1.3333;
      aspectRow.style.display = activeMode === 'profile' ? 'none' : 'flex';
      guide.classList.toggle('is-circle', activeMode === 'profile');

      aspectRow.querySelectorAll('.crop-ratio-btn').forEach(function (b) {
        const r = parseFloat(b.getAttribute('data-ratio'));
        b.classList.toggle('active', Math.abs(r - activeRatio) < 0.01);
      });

      const reader = new FileReader();
      reader.onload = function (ev) {
        const img = new Image();
        img.onload = function () {
          loadedImg = img;
          modal.hidden = false;
          resetTransform();
        };
        img.onerror = function () {
          alert('Could not read image file. Please select a valid JPG/JPEG photo.');
          closeCrop(true);
        };
        img.src = ev.target.result;
      };
      reader.readAsDataURL(file);
    }

    document.querySelectorAll('input[type="file"][data-crop]').forEach(function (input) {
      input.addEventListener('change', function () {
        if (bypassChange || !input.files || !input.files.length) return;
        const file = input.files[0];
        const name = file.name.toLowerCase();
        const maxMb = parseFloat(input.getAttribute('data-max-mb') || '5');
        if (!name.endsWith('.jpg') && !name.endsWith('.jpeg')) {
          alert('Only JPG and JPEG photo files are allowed.');
          input.value = '';
          return;
        }
        if (file.size > maxMb * 1024 * 1024) {
          alert('Photo must be ' + maxMb + ' MB or smaller.');
          input.value = '';
          return;
        }
        openCrop(input, file);
      });
    });

    // Aspect ratio switcher
    aspectRow.querySelectorAll('.crop-ratio-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        aspectRow.querySelectorAll('.crop-ratio-btn').forEach(function (b) { b.classList.remove('active'); });
        btn.classList.add('active');
        activeRatio = parseFloat(btn.getAttribute('data-ratio')) || 0;
        offsetX = 0;
        offsetY = 0;
        renderCrop();
      });
    });

    // Zoom slider + mouse wheel
    zoomSlider.addEventListener('input', function () {
      zoom = parseFloat(zoomSlider.value) || 1;
      renderCrop();
    });
    stage.addEventListener('wheel', function (e) {
      if (modal.hidden || !loadedImg) return;
      e.preventDefault();
      const delta = e.deltaY < 0 ? 0.1 : -0.1;
      zoom = Math.max(1, Math.min(3, zoom + delta));
      zoomSlider.value = zoom.toFixed(2);
      renderCrop();
    }, { passive: false });

    // Drag to pan (mouse + touch)
    function startDrag(clientX, clientY) {
      if (!loadedImg) return;
      isDragging = true;
      dragStartX = clientX;
      dragStartY = clientY;
      dragBaseX = offsetX;
      dragBaseY = offsetY;
    }
    function moveDrag(clientX, clientY) {
      if (!isDragging || !loadedImg) return;
      offsetX = dragBaseX + (clientX - dragStartX);
      offsetY = dragBaseY + (clientY - dragStartY);
      renderCrop();
    }
    function endDrag() { isDragging = false; }

    canvas.addEventListener('mousedown', function (e) { startDrag(e.clientX, e.clientY); });
    window.addEventListener('mousemove', function (e) { moveDrag(e.clientX, e.clientY); });
    window.addEventListener('mouseup', endDrag);

    canvas.addEventListener('touchstart', function (e) {
      if (e.touches.length === 1) startDrag(e.touches[0].clientX, e.touches[0].clientY);
    }, { passive: true });
    window.addEventListener('touchmove', function (e) {
      if (isDragging && e.touches.length === 1) moveDrag(e.touches[0].clientX, e.touches[0].clientY);
    }, { passive: true });
    window.addEventListener('touchend', endDrag);

    rotateBtn.addEventListener('click', function () {
      rotation = (rotation + 90) % 360;
      offsetX = 0;
      offsetY = 0;
      renderCrop();
    });
    resetBtn.addEventListener('click', resetTransform);
    cancelBtn.addEventListener('click', function () { closeCrop(true); });
    cancelX.addEventListener('click', function () { closeCrop(true); });

    // Apply cropped/resized image back into the file input via DataTransfer
    applyBtn.addEventListener('click', function () {
      if (!loadedImg || !activeInput) return;
      const previewDims = { cw: canvas.width, ch: canvas.height };
      const maxOut = activeMode === 'profile' ? 512 : 1200;
      let outW, outH;
      if (activeMode === 'profile') {
        outW = 512;
        outH = 512;
      } else {
        const aspect = previewDims.cw / previewDims.ch;
        if (aspect >= 1) {
          outW = Math.min(maxOut, Math.round(getRotatedDims().w));
          if (outW < 600) outW = Math.min(maxOut, Math.round(previewDims.cw * 2));
          outH = Math.round(outW / aspect);
        } else {
          outH = Math.min(maxOut, Math.round(getRotatedDims().h));
          if (outH < 600) outH = Math.min(maxOut, Math.round(previewDims.ch * 2));
          outW = Math.round(outH * aspect);
        }
      }

      const outCanvas = document.createElement('canvas');
      outCanvas.width = outW;
      outCanvas.height = outH;
      const octx = outCanvas.getContext('2d');
      const ratioX = outW / previewDims.cw;
      const ratioY = outH / previewDims.ch;
      const baseScale = getBaseScale(previewDims.cw, previewDims.ch);
      const scale = baseScale * zoom * ratioX;

      octx.fillStyle = '#ffffff';
      octx.fillRect(0, 0, outW, outH);
      octx.save();
      octx.translate(outW / 2 + offsetX * ratioX, outH / 2 + offsetY * ratioY);
      octx.rotate((rotation * Math.PI) / 180);
      octx.scale(scale, scale);
      octx.drawImage(loadedImg, -loadedImg.naturalWidth / 2, -loadedImg.naturalHeight / 2);
      octx.restore();

      const targetInput = activeInput;
      const autoSubmitId = targetInput.getAttribute('data-auto-submit');
      outCanvas.toBlob(function (blob) {
        if (!blob) {
          closeCrop(true);
          return;
        }
        const croppedFile = new File([blob], 'cropped_photo.jpg', { type: 'image/jpeg' });
        const dt = new DataTransfer();
        dt.items.add(croppedFile);
        bypassChange = true;
        targetInput.files = dt.files;
        bypassChange = false;

        // Render preview thumbnail in adjacent .crop-preview-slot if present
        const slot = targetInput.parentElement ? targetInput.parentElement.querySelector('.crop-preview-slot') : null;
        if (slot) {
          slot.textContent = '';
          const thumb = document.createElement('img');
          thumb.src = URL.createObjectURL(blob);
          thumb.alt = 'Selected preview';
          thumb.className = 'crop-preview-thumb';
          thumb.setAttribute('data-lightbox', 'Selected Photo Preview');
          const info = document.createElement('span');
          info.className = 'crop-preview-info';
          info.textContent = outW + '×' + outH + ' px · ' + Math.max(1, Math.round(blob.size / 1024)) + ' KB';
          slot.appendChild(thumb);
          slot.appendChild(info);
        }

        closeCrop(false);
        if (autoSubmitId) {
          const form = document.getElementById(autoSubmitId);
          if (form) form.submit();
        }
      }, 'image/jpeg', 0.90);
    });

    window.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !modal.hidden) closeCrop(true);
    });
  }

  /* ── Blurred-Background Photo Lightbox Viewer ────────────────────────── */
  function initPhotoLightbox() {
    const box = document.getElementById('photoLightbox');
    const imgEl = document.getElementById('lightboxImg');
    const capEl = document.getElementById('lightboxCaption');
    const closeBtn = document.getElementById('lightboxClose');
    if (!box || !imgEl) return;

    function openLightbox(src, caption) {
      if (!src) return;
      imgEl.src = src;
      imgEl.classList.remove('is-zoomed');
      capEl.textContent = caption || '';
      box.hidden = false;
      requestAnimationFrame(function () { box.classList.add('open'); });
    }

    function closeLightbox() {
      box.classList.remove('open');
      setTimeout(function () {
        box.hidden = true;
        imgEl.src = '';
        imgEl.classList.remove('is-zoomed');
      }, 180);
    }

    // Event delegation so dynamically created thumbnails also enlarge smoothly
    document.addEventListener('click', function (e) {
      const target = e.target.closest('.item-photos img, .item-row img, .main-avatar, img[data-lightbox]');
      if (!target) return;
      e.preventDefault();
      e.stopPropagation();
      const cap = target.getAttribute('data-lightbox') || target.getAttribute('alt') || 'Photo Preview';
      openLightbox(target.currentSrc || target.src, cap);
    });

    imgEl.addEventListener('click', function (e) {
      e.stopPropagation();
      imgEl.classList.toggle('is-zoomed');
    });
    closeBtn.addEventListener('click', closeLightbox);
    box.addEventListener('click', function (e) {
      if (e.target === box) closeLightbox();
    });
    window.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !box.hidden) closeLightbox();
    });
  }
})();
