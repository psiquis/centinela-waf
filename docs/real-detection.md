# A real detection: ciberseguridad.blog, 31 December 2026

One case, on our own site, told with what happened and what did not work. It is not a measurement.

## What happened

On 31 December 2026 we pointed an AI pentesting tool at [ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/), a site we own, with Open Autonomous WAF (OAW) watching it. Ten minutes into the traffic peak, OAW raised a high severity alert and proposed a rule.

![Overview with one pending alert](img/oaw-overview-en.png)

The alert, as the engine wrote it with no model: 54% of 377 requests in the window ended in a 4xx error, and they came from one network, AS13335, from 2 addresses. The proposed rule combined that network, a browser name and the GET method, with a managed challenge as first action, and the replay against the previous 7 days put the legitimate traffic it would have touched at 0.057% at most.

![The alert, its evidence and the proposed rule](img/oaw-alert-en.png)

## What the analyst did

The rule was **not approved**. AS13335 is a shared network that legitimate visitors of the site also use. That is the decision the product leaves to a person: the engine can say that a rule would have touched little past traffic, not whose traffic it is.

## What the review panel said

**During the live test the panel did not answer.** The key entered for OpenRouter was a management key, not an API key, so the provider refused every request. The alert kept the brief written from the figures, and the console showed each reviewer as "No answer" with the reason, which is what the screenshots show.

**Later the same day the panel was run again on the same stored alert, with a valid key.** The three reviewers answered in about 20 seconds: 3 of 3 said "attack", with medium confidence. Two of them independently pointed out that the source network (AS13335) is shared and that the traffic could come from a tool of the owner, which is what it was.

This is a run after the fact on a single alert. It shows that the panel works end to end with a hosted provider. It does not show how often it is right.

## More screenshots

| Queue | Figures and checks | Models |
| --- | --- | --- |
| ![Alert queue](img/oaw-queue-en.png) | ![Rule, checks before approving and figures](img/oaw-figures-en.png) | ![Agents and connections](img/oaw-models-en.png) |

What Cloudflare showed for the same half hour:

![Cloudflare analytics during the test](img/cf-traffic-30min.png)

## What this case does and does not show

- It shows the path from traffic to alert to proposed rule working on the real traffic of a site behind Cloudflare.
- It shows why the decision belongs to a person: the rule was technically narrow and still wrong to apply.
- It does not show a rule stopping an attack: none was applied.
- It is one alert on one small site. The week of traffic analyzed before it is in [What is tested](testing-and-limits.md#a-real-week).
