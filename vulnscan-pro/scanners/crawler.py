import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)

class CrawledPage:
    def __init__(self, url: str, depth: int):
        self.url = url
        self.depth = depth
        self.forms = []
        self.params = {}

class Crawler:
    """
    Breadth-First Search (BFS) Web Crawler.
    Extracts URLs, forms, and query parameters.
    """
    def __init__(self, target_url: str, depth_limit: int = 3, max_urls: int = 100):
        self.target_url = target_url
        self.depth_limit = depth_limit
        self.max_urls = max_urls
        self.visited = set()
        self.domain = urlparse(target_url).netloc
        self.pages: List[CrawledPage] = []
        
    def is_same_domain(self, url: str) -> bool:
        return urlparse(url).netloc == self.domain or urlparse(url).netloc == ""
        
    def crawl(self) -> List[CrawledPage]:
        queue = [(self.target_url, 0)]
        
        while queue and len(self.visited) < self.max_urls:
            current_url, current_depth = queue.pop(0)
            
            if current_url in self.visited or current_depth > self.depth_limit:
                continue
                
            self.visited.add(current_url)
            logger.info(f"Crawling: {current_url} at depth {current_depth}")
            
            try:
                response = requests.get(current_url, timeout=10)
                if 'text/html' not in response.headers.get('Content-Type', ''):
                    continue
                    
                page = CrawledPage(current_url, current_depth)
                soup = BeautifulSoup(response.text, 'html.parser')
                
                # Extract Forms
                for form in soup.find_all('form'):
                    form_details = {
                        'action': form.get('action', ''),
                        'method': form.get('method', 'get').lower(),
                        'inputs': []
                    }
                    for input_tag in form.find_all(['input', 'textarea', 'select']):
                        input_name = input_tag.get('name')
                        if input_name:
                            form_details['inputs'].append({
                                'name': input_name,
                                'type': input_tag.get('type', 'text')
                            })
                    page.forms.append(form_details)
                
                # Extract Query Params
                parsed_url = urlparse(current_url)
                if parsed_url.query:
                    params = dict(q.split('=') for q in parsed_url.query.split('&') if '=' in q)
                    page.params = params
                
                self.pages.append(page)
                
                # Find Links
                if current_depth < self.depth_limit:
                    for link in soup.find_all('a', href=True):
                        href = link.get('href')
                        full_url = urljoin(current_url, href)
                        full_url = full_url.split('#')[0] # Remove fragments
                        
                        if self.is_same_domain(full_url) and full_url not in self.visited:
                            queue.append((full_url, current_depth + 1))
                            
            except requests.RequestException as e:
                logger.error(f"Failed to crawl {current_url}: {e}")
                
        return self.pages
