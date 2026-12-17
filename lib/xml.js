'use strict';

const NAMED_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '-',
  mdash: '-',
  rsquo: "'",
  lsquo: "'",
  rdquo: '"',
  ldquo: '"',
  hellip: '...',
  copy: '(c)',
  reg: '(R)'
};

/**
 * Decode XML and common HTML character entities.
 */
function decodeEntities(str) {
  if (!str) return '';
  return String(str).replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (match, entity) => {
    if (entity[0] === '#') {
      const isHex = entity[1] === 'x' || entity[1] === 'X';
      const code = parseInt(isHex ? entity.slice(2) : entity.slice(1), isHex ? 16 : 10);
      if (!Number.isNaN(code) && code > 0 && code <= 0x10ffff) {
        try {
          return String.fromCodePoint(code);
        } catch {
          return match;
        }
      }
      return match;
    }
    const lower = entity.toLowerCase();
    return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower)
      ? NAMED_ENTITIES[lower]
      : match;
  });
}

/**
 * Strip CDATA wrappers if present.
 */
function unwrapCdata(str) {
  if (!str) return '';
  return String(str).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
}

/**
 * Remove HTML/XML tags and collapse whitespace into clean plain text.
 */
function stripHtml(str) {
  if (!str) return '';
  let text = unwrapCdata(str);
  text = decodeEntities(text);
  text = text
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');
  text = decodeEntities(text);
  return text.replace(/\s+/g, ' ').trim();
}

/**
 * Extract the inner value of the first matching tag (supports namespace prefixes like dc:date).
 */
function extractTag(block, tagNames) {
  for (const tag of tagNames) {
    const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}>`, 'i');
    const match = regex.exec(block);
    if (match && match[1] !== undefined) {
      return unwrapCdata(match[1]).trim();
    }
  }
  return '';
}

/**
 * Extract attribute value from an HTML/XML tag string.
 */
function extractAttr(tagAttrs, attrName) {
  const regex = new RegExp(`${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = regex.exec(tagAttrs || '');
  if (!m) return '';
  return decodeEntities((m[1] ?? m[2] ?? m[3] ?? '').trim());
}

/**
 * Extract link from Atom <entry> or RSS/RDF <item>.
 */
function extractLink(block, isAtom) {
  if (isAtom) {
    const linkTagRegex = /<link\b([^>]*?)\/?>/gi;
    const links = [];
    let m;
    while ((m = linkTagRegex.exec(block)) !== null) {
      const attrs = m[1] || '';
      const href = extractAttr(attrs, 'href');
      const rel = (extractAttr(attrs, 'rel') || 'alternate').toLowerCase();
      if (href) {
        links.push({ href, rel });
      }
    }
    const alternate = links.find((l) => l.rel === 'alternate');
    if (alternate) return alternate.href;
    if (links.length > 0) return links[0].href;
  }

  const rawLink = extractTag(block, ['link', 'guid']);
  if (rawLink && /^https?:\/\//i.test(stripHtml(rawLink))) {
    return stripHtml(rawLink);
  }

  // Fallback: Atom-style self-closing <link href="..."/> inside RSS/hybrid feeds
  const fallbackMatch = /<link\b([^>]*?)\/?>/i.exec(block);
  if (fallbackMatch) {
    const href = extractAttr(fallbackMatch[1], 'href');
    if (href && /^https?:\/\//i.test(href)) {
      return href;
    }
  }
  return '';
}

/**
 * Normalize a date string into ISO 8601 when valid, otherwise empty string.
 */
function normalizeDate(raw) {
  if (!raw) return '';
  const cleaned = stripHtml(raw);
  const parsed = new Date(cleaned);
  if (Number.isNaN(parsed.getTime())) {
    return '';
  }
  return parsed.toISOString();
}

/**
 * Parse RSS 2.0, Atom, or RDF XML feed text into normalized items.
 * @param {string} xmlText
 * @returns {Array<{title: string, link: string, summary: string, publishedAt: string, sourceName: string}>}
 */
function parseFeedXml(xmlText) {
  if (!xmlText || typeof xmlText !== 'string') {
    return [];
  }

  const items = [];
  const isAtom = /<feed[\s>]/i.test(xmlText) && /<entry[\s>]/i.test(xmlText);

  let feedTitle = '';
  if (isAtom) {
    const headerSlice = xmlText.split(/<entry[\s>]/i)[0] || '';
    feedTitle = stripHtml(extractTag(headerSlice, ['title']));
  } else {
    const headerSlice = xmlText.split(/<item[\s>]/i)[0] || '';
    feedTitle = stripHtml(extractTag(headerSlice, ['title']));
  }

  const blockRegex = isAtom
    ? /<entry\b[^>]*>([\s\S]*?)<\/entry>/gi
    : /<item\b[^>]*>([\s\S]*?)<\/item>/gi;

  let match;
  while ((match = blockRegex.exec(xmlText)) !== null) {
    const block = match[1];
    const title = stripHtml(extractTag(block, ['title']));
    const link = extractLink(block, isAtom);
    const rawSummary = extractTag(block, [
      'content:encoded',
      'description',
      'summary',
      'content'
    ]);
    const summary = stripHtml(rawSummary).slice(0, 800);
    const rawDate = extractTag(block, [
      'pubDate',
      'published',
      'updated',
      'dc:date',
      'date'
    ]);
    const publishedAt = normalizeDate(rawDate);
    const itemSource = stripHtml(extractTag(block, ['source'])) || feedTitle;

    if (!title && !link) continue;

    items.push({
      title: title || link,
      link,
      summary,
      publishedAt,
      sourceName: itemSource
    });
  }

  return items;
}

module.exports = {
  decodeEntities,
  stripHtml,
  parseFeedXml
};
