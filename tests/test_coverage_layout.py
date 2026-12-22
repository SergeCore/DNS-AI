import sys
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from coverage_layout import coverage_rows, render_coverage, render_service_cards, DETAIL_FILES
from dashboard_readme import render_readme

SVG = '{http://www.w3.org/2000/svg}'


def row(name, ok=8, total=10):
    return {'name': name, 'total': total, 'ok': ok, 'single': 0, 'repeated': 0,
            'unknown': total-ok, 'stale': ok, 'success_percent': 100 if ok else None}


class CoverageLayoutTests(unittest.TestCase):
    def test_move_other_after_named_with_all_metrics(self):
        input_rows = [row('Gemini / Google AI'), row('Другие сервисы', 2, 5),
                      row('GitHub Copilot', 0), row('Meta AI', 4)]
        self.assertEqual(coverage_rows(input_rows), [input_rows[i] for i in [0,2,3,1]])
        svg = render_coverage(input_rows)
        group = ET.fromstring(svg).find(SVG+'g')
        labels = [e.text for e in group if e.get('x') == '24' and e.get('font-size') == '18']
        self.assertEqual(labels[:3], ['Gemini / Google AI','GitHub Copilot / Visual Studio','Meta AI / Muse'])
        self.assertEqual(labels[-1], 'Другие сервисы')
        self.assertEqual(len(labels), len(DETAIL_FILES))
        metrics = [e.text for e in group if e.get('x') == '680']
        self.assertEqual(metrics[:3], ['100% · 8/10 · 8','— · 0/10 · 0','100% · 4/10 · 4'])
        self.assertEqual(metrics[-1], '100% · 2/5 · 2')

    def test_invalid_or_duplicate_data_fails_closed(self):
        for rows in ([row('unknown')], [row('GitHub Copilot')]*2,
                     [dict(row('Meta AI'), unknown=99)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                render_coverage(rows)
        self.assertIn('Нет отдельной истории', render_coverage([]))
        pairs = {('1.1.1.1','api.individual.githubcopilot.com')}
        self.assertIn('Опубл. пар: 1', render_coverage([],pairs))
        cards = render_service_cards([],pairs)
        self.assertEqual(set(cards), DETAIL_FILES)
        self.assertIn('Опубликовано: 1 DNS-пар', cards['monitoring/service-github-copilot.svg'])
        self.assertIn('Опубликовано: 0 DNS-пар', cards['monitoring/service-meta-muse.svg'])

    def test_readme_shows_security_charts_before_history(self):
        readme = render_readme({'time': '2026-12-22T20:00:00+00:00', 'publication': 'publish',
                               'regions': {'belarus': {'configured': False}, 'russia': {'configured': False}}})
        self.assertTrue(readme.startswith('# DNS-AI Observatory'))
        self.assertNotIn('monitoring/hero.svg', readme)
        self.assertLess(readme.index('monitoring/coverage.svg'), readme.index('monitoring/service-github-copilot.svg'))
        self.assertLess(readme.index('monitoring/reputation.svg'), readme.index('monitoring/history.svg'))
        self.assertLess(readme.index('monitoring/registry.svg'), readme.index('monitoring/history.svg'))
        self.assertIn('![VirusTotal', readme)
