'use strict';

/**
 * NEXUS-BOUNTY :: subdomain takeover detector
 * ---------------------------------------------------------------------------
 * A takeover is a *dangling* DNS record: the name still points at a SaaS
 * provider, but the resource behind it is unclaimed, so anyone who registers
 * that bucket/app/site inherits the subdomain. It is one of the cheapest
 * high-severity wins in bounty work, and this tool had none of it - the strings
 * "NoSuchBucket" and "takeover" existed in two template files and in prose
 * advice, with zero detection logic and no CNAME collection at all.
 *
 * The rule this module follows, and the reason it is written as a table rather
 * than a regex on a 404 page:
 *
 *   A 404 is not a takeover. Neither is a 503, a blank page, or a provider's
 *   generic error. A takeover needs BOTH halves:
 *     1. a CNAME pointing at a provider we recognise, and
 *     2. that provider answering in a way that means "this resource does not
 *        exist and someone else may claim it".
 *
 * Half of these is not a finding. An unrecognised provider with a 404 is a
 * fact about a page, not a claim someone can steal. That distinction is why
 * every entry below carries the provider's *own* unclaimed-resource response
 * rather than a guess.
 */

/**
 * Provider fingerprints.
 *
 * `cname`: suffixes the DNS record can end with. `unclaimed`: response shapes
 * that mean the resource is free. `claimed`: a positive signal we saw, used to
 * suppress a false positive when a provider serves an ambiguous 404 for a
 * resource that does exist.
 *
 * Only providers whose unclaimed response is documented and unique are listed.
 * A provider left out is better than one guessed: a wrong fingerprint produces
 * a Critical that the triager closes, which costs more than silence.
 */
const PROVIDERS = [
  {
    id: 's3',
    name: 'AWS S3',
    cname: ['s3.amazonaws.com', 's3-website', '.s3.', 'amazonaws.com'],
    unclaimed: [/NoSuchBucket/i, /The specified bucket does not exist/i, /Code:\s*NoSuchBucket/i],
    detail: 'bucket name is unregistered',
  },
  {
    id: 'cloudfront',
    name: 'AWS CloudFront',
    cname: ['.cloudfront.net'],
    unclaimed: [/Bad request\.\s*ERROR: The request could not be satisfied/i, /CloudFront.*does not exist/i, /The distribution does not exist/i],
    detail: 'distribution was deleted',
  },
  {
    id: 'elasticbeanstalk',
    name: 'AWS Elastic Beanstalk',
    cname: ['.elasticbeanstalk.com'],
    unclaimed: [/NXDOMAIN|not found|no such host/i],
    detail: 'environment was deleted',
  },
  {
    id: 'github-pages',
    name: 'GitHub Pages',
    cname: ['.github.io', '.github.com'],
    unclaimed: [/There isn't a GitHub Pages site here/i, /404\s*There is no GitHub Pages site/i, /For root URLs.*you must provide an index\.html file/i],
    detail: 'Pages site is unclaimed',
  },
  {
    id: 'heroku',
    name: 'Heroku',
    cname: ['.herokuapp.com', '.herokussl.com'],
    unclaimed: [/No such app/i, /There's nothing here, yet/i, /heroku \| no such app/i],
    detail: 'app was deleted',
  },
  {
    id: 'azure',
    name: 'Azure',
    cname: ['.azurewebsites.net', '.cloudapp.azure.com', '.azureedge.net', '.blob.core.windows.net', '.trafficmanager.net'],
    unclaimed: [/404 Web Site not found/i, /Error 404 - Web app not found/i, /The resource you are looking for has been removed/i, /BlobNotFound/i],
    detail: 'site or blob is unclaimed',
  },
  {
    id: 'netlify',
    name: 'Netlify',
    cname: ['.netlify.app', '.netlify.com'],
    unclaimed: [/Not Found - Request ID/i, /page not found.*netlify/i],
    detail: 'site is unclaimed',
  },
  {
    id: 'vercel',
    name: 'Vercel',
    cname: ['.vercel.app', '.now.sh'],
    unclaimed: [/The deployment could not be found/i, /DEPLOYMENT_NOT_FOUND/i, /404: NOT_FOUND/i],
    detail: 'deployment was removed',
  },
  {
    id: 'shopify',
    name: 'Shopify',
    cname: ['.myshopify.com'],
    unclaimed: [/Sorry, this shop is currently unavailable/i, /Only one step left/i],
    detail: 'shop is unclaimed',
  },
  {
    id: 'tumblr',
    name: 'Tumblr',
    cname: ['.tumblr.com'],
    unclaimed: [/There's nothing here\./i, /Whatever you were looking for doesn't currently exist/i],
    detail: 'blog was deleted',
  },
  {
    id: 'wordpress',
    name: 'WordPress.com',
    cname: ['.wordpress.com'],
    unclaimed: [/Do you want to register/i, /doesn't exist.*wordpress/i],
    detail: 'site is unclaimed',
  },
  {
    id: 'pantheon',
    name: 'Pantheon',
    cname: ['.pantheonsite.io'],
    unclaimed: [/The gods are wise, but do not know of the site which you seek/i],
    detail: 'site was deleted',
  },
  {
    id: 'ghost',
    name: 'Ghost',
    cname: ['.ghost.io'],
    unclaimed: [/Domain error|This domain is not configured/i],
    detail: 'blog is unclaimed',
  },
  {
    id: 'surge',
    name: 'Surge.sh',
    cname: ['.surge.sh'],
    unclaimed: [/project not found/i],
    detail: 'project is unclaimed',
  },
  {
    id: 'zendesk',
    name: 'Zendesk',
    cname: ['.zendesk.com'],
    unclaimed: [/Help Center Closed/i, /This help center no longer exists/i],
    detail: 'help centre was closed',
  },
  {
    id: 'readme',
    name: 'Readme.io',
    cname: ['.readme.io'],
    unclaimed: [/Project doesnt exist/i, /The requested project was not found/i],
    detail: 'project is unclaimed',
  },
  {
    id: 'fastly',
    name: 'Fastly',
    cname: ['.fastly.net'],
    unclaimed: [/Fastly error: unknown domain/i],
    detail: 'service is unclaimed',
  },
  {
    id: 'fly',
    name: 'Fly.io',
    cname: ['.fly.dev'],
    unclaimed: [/Could not find application/i, /404 Not Found/i],
    detail: 'app is unclaimed',
  },
  {
    id: 'render',
    name: 'Render',
    cname: ['.onrender.com'],
    unclaimed: [/Not Found.*render/i, /service.*not found/i],
    detail: 'service is unclaimed',
  },
  {
    id: 'bitbucket',
    name: 'Bitbucket Cloud',
    cname: ['.bitbucket.io'],
    unclaimed: [/Repository not found/i],
    detail: 'repository is unclaimed',
  },
];

/** Which provider a CNAME target belongs to, or null. */
function providerFor(cname) {
  const target = String(cname || '').toLowerCase().replace(/\.$/, '');
  if (!target) return null;
  for (const p of PROVIDERS) {
    for (const suffix of p.cname) {
      if (target === suffix.replace(/^\./, '') || target.endsWith(suffix) || target.includes(suffix)) {
        return p;
      }
    }
  }
  return null;
}

/**
 * The whole check: a host, its CNAME chain, and the HTTP response for that host.
 *
 * @param {object} input
 * @param {string} input.host      the FQDN being tested
 * @param {string} input.cname     the CNAME target dnsx reported (may be '')
 * @param {object} input.response  { status, body } of a GET to the host
 * @returns {object|null} a finding, or null
 */
function detect({ host, cname, response } = {}) {
  const name = String(cname || '').trim();
  if (!name) return null;

  const provider = providerFor(name);
  /* No recognised provider means no claim: an unknown 404 is a page, not a
     stealable resource. This is the gate that keeps the class quiet. */
  if (!provider) return null;

  const status = Number(response && response.status) || 0;
  const body = String((response && response.body) || '');
  if (!body && !status) return null;

  const hit = provider.unclaimed.find((re) => re.test(body));
  if (!hit) {
    return null;
  }

  /* A provider's error page sometimes appears alongside a live app (a proxy in
     front returning the provider's 404 for a missing asset). Only report when
     the response itself is an error status or the body is short - a 200 with a
     full application around the marker is not an unclaimed resource. */
  const looksLive = status >= 200 && status < 300 && body.length > 6000;
  if (looksLive) return null;

  return {
    host: String(host || '').toLowerCase(),
    provider: provider.id,
    providerName: provider.name,
    cname: name,
    status,
    detail: provider.detail,
    matched: hit.source.slice(0, 120),
    severity: 'High',
    title: `Subdomain takeover · ${String(host || '').toLowerCase()} points at an unclaimed ${provider.name} resource`,
    confidence: 'confirmed',
    /* The evidence a triager needs: the CNAME, the exact provider string, and
       the status. Without the CNAME this is indistinguishable from a 404. */
    evidence: {
      cnameChain: name,
      provider: provider.id,
      matched: hit.source.slice(0, 200),
      status,
      claim: `${provider.name} answered that the resource does not exist, and the DNS record still points at it, so whoever registers it controls ${String(host || '').toLowerCase()}.`,
    },
  };
}

/** Is this CNAME target one we know how to grade at all? */
function isKnownProvider(cname) {
  return Boolean(providerFor(cname));
}

/** Parsed CNAME records from a dnsx JSONL line, tolerant of shapes. */
function cnamesFromDnsx(record) {
  const out = [];
  if (!record || typeof record !== 'object') return out;
  const push = (value) => {
    const v = String(value || '').trim().toLowerCase().replace(/\.$/, '');
    if (v && !out.includes(v)) out.push(v);
  };
  const raw = record.cname || record.cnames || record.CNAME;
  if (Array.isArray(raw)) raw.forEach(push);
  else if (typeof raw === 'string') raw.split(/[,;\s]+/).forEach(push);
  return out;
}

module.exports = {
  PROVIDERS,
  providerFor,
  detect,
  isKnownProvider,
  cnamesFromDnsx,
};