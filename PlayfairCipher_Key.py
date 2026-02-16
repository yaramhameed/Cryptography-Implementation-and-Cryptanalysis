from pathlib import Path
import math
import pandas as pd
from math import ceil
from copy import deepcopy
import csv
import numpy as np

CLASS_1="ABCDEFGHILMNOPQRSTUVWXYZ"
CLASS_2="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
CLASS_3="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789$^"

class PlayfairCipher:
    """
    ----------------------------------------------------
    Cipher name: Playfair Cipher
    Description: 
    By: Bahauldeen Qabani 20220106
        Yara Al-Mahameed 20220822
    ----------------------------------------------------
    """

    def __init__(self, CLASS="CLASS_1"):
        self.M_SIZE=0
        self.BASE=" "
        if CLASS==CLASS_1:
            self.M_SIZE=5
            self.BASE=CLASS_1
        elif CLASS==CLASS_2:
            self.M_SIZE=6
            self.BASE=CLASS_2
        else:
            self.M_SIZE=8
            self.BASE=CLASS_3
        self.KEY  = [[''] * self.M_SIZE for _ in range(self.M_SIZE)]
        order = self.spiral_coords(self.M_SIZE)
        i=0
        for i, (r, c) in enumerate(order):
            if i < len(self.BASE):
                self.KEY[r][c] = self.BASE[i]
        return

    def get_key(self):
        return deepcopy(self.KEY)

    def set_key(self, key):
        if not self.valid_key(key):
            return False
        order = self.spiral_coords(self.M_SIZE)
        i=0
        for (r,c) in order:
            self.KEY[r][c]=key[i]
            i+=1
        return True
    def __str__(self):
        print("Base of cipher: ", self.BASE)
        print("Size of Matrix: ", self.M_SIZE)
        print("Key of Cipher: ", self.KEY)
        return ''
    def find_position(self, char):
        row = 0
        col = 0
        for row in range(self.M_SIZE):
            for col in range(self.M_SIZE):
                if char==self.KEY[row][col]:
                    return (row,col)
        return (-1,-1)

    def valid_key(self, key):
        if not isinstance(key,str):
            return False
        if len(key) != len(self.BASE):
            return False
        for i in key:
            if i not in self.BASE:
                return False
        if len(set(key)) != len(key):
            return False
        return True

    def preprocess_plaintext(self, plaintext):
        post_plaintext = ''
        if (len(plaintext) % 2) != 0:
            plaintext.append('X')
        plaintext.upper()
        i=0
        j=i+1
        for i,j in range(len(plaintext)):
            post_plaintext.append(plaintext[i])
            post_plaintext.append(plaintext[j])
            if post_plaintext[i]==post_plaintext[j]:
                post_plaintext[j]='X'
            i+=2
            j+=2
        return post_plaintext

    def encrypt(self, plaintext):
        ciphertext = ''
        i=0
        j=i+1
        for i,j in range(len(plaintext)):
            r1,c1=self.find_position(plaintext[i])
            r2,c2=self.find_position(plaintext[j])
            if r1==r2:
                if (c1==self.M_size - 1):
                    ciphertext.append(self.KEY[r1][0])
                    ciphertext.append(self.KEY[r2][c2+1])
                elif (c2==self.M_size - 1):
                    ciphertext.append(self.KEY[r1][c1+1])
                    ciphertext.append(self.KEY[r2][0])
                else:
                    ciphertext.append(self.KEY[r1][c1+1])
                    ciphertext.append(self.KEY[r2][c2+1])
            elif c1==c2:
                if (r1==self.M_size - 1):
                    ciphertext.append(self.KEY[0][c1])
                    ciphertext.append(self.KEY[r2+1][c2])
                elif (r2==self.M_size - 1):
                    ciphertext.append(self.KEY[r1+1][c1])
                    ciphertext.append(self.KEY[0][c2])
                else:
                    ciphertext.append(self.KEY[r1+1][c1])
                    ciphertext.append(self.KEY[r2+1][c2])
            else:
                if c1>c2:
                    csum=c1-c2
                    ciphertext.append(self.KEY[r1][c1-csum])
                    ciphertext.append(self.KEY[r2][c2+csum])
                if c2>c1:
                    csum=c2-c1
                    ciphertext.append(self.KEY[r1][c1+csum])
                    ciphertext.append(self.KEY[r2][c2-csum])
            i+=2
            j+=2
        return ciphertext

    def decrypt(self, ciphertext):
        plaintext = ''
        i=0
        j=i+1
        for i,j in range(len(ciphertext)):
            r1,c1=self.find_position(ciphertext[i])
            r2,c2=self.find_position(ciphertext[j])
            if r1==r2:
                if (c1==0):
                    plaintext.append(self.KEY[r1][self.M_size - 1])
                    plaintext.append(self.KEY[r2][c2-1])
                elif (c2==0):
                    plaintext.append(self.KEY[r1][c1-1])
                    plaintext.append(self.KEY[r2][self.M_size - 1])
                else:
                    plaintext.append(self.KEY[r1][c1-1])
                    plaintext.append(self.KEY[r2][c2-1])
            elif c1==c2:
                if (r1==0):
                    plaintext.append(self.KEY[self.M_size - 1][c1])
                    plaintext.append(self.KEY[r2-1][c2])
                elif (r2==0):
                    plaintext.append(self.KEY[r1-1][c1])
                    plaintext.append(self.KEY[self.Msize - 1][c2])
                else:
                    plaintext.append(self.KEY[r1-1][c1])
                    plaintext.append(self.KEY[r2-1][c2])
            else:
                if c1>c2:
                    csum=c1-c2
                    plaintext.append(self.KEY[r1][c1+csum])
                    plaintext.append(self.KEY[r2][c2-csum])
                if c2>c1:
                    csum=c2-c1
                    plaintext.append(self.KEY[r1][c1-csum])
                    plaintext.append(self.KEY[r2][c2+csum])
            i+=2
            j+=2
        return plaintext

    def encrypt_file(self, input_path, output_path):
        with open(input_path, "r") as infile:
            plain_text = infile.read()
        encrypted_text = self.encrypt(plain_text)

        with open(output_path, "w") as outfile:
            outfile.write(encrypted_text)
        return

    def decrypt_file(self, input_path, output_path):
        with open(input_path, "r") as infile:
            cipher_text = infile.read()
        decrypted_text = self.decrypt(cipher_text)

        with open(output_path, "w") as outfile:
            outfile.write(decrypted_text)
        return

    @staticmethod
    def plaintext_score(text):
        score = 0.0

        assert type(text) == str, 'invalid input'

        # read the valid English words from engmix.txt and store them in a dictionary-like list structure addressed by the first alphabetic character of the words
        # for instance, all words starting with 'a' are stored in dict_list[0], and so on
        dictionary_file = "engmix.txt"
        lower = "".join([chr(ord('a') + i) for i in range(26)])
        alphabet = lower
        try:
            infile = open(dictionary_file, 'r', encoding="ISO-8859-15")
            dict_words = infile.readlines()
            dict_list = [[] for _ in range(26)]
            for w in dict_words:
                word = w.strip('\n')
                if word:  # guard empty lines
                    dict_list[alphabet.index(word[0])].append(word)
            infile.close()
        except FileNotFoundError:
            print('Error(load_dictionary_file): failed to open given file')
            dict_list = []
        
        words = []
        for sublist in dict_list:
            for word in sublist:       
                words.append(word)     

        text_words = text.lower().split()

        if not text_words:
            return 0.0

        matches = 0
        for w in text_words:
            if w in words:
                matches += 1

        score = matches / len(text_words)

        return score

    @staticmethod
    def bigram_frequency_attack(ciphertext):
        plaintext = ''
        score = 0.0
        computation_time = 0

        assert type(ciphertext) == str, 'invalid input'

        # Read English Bigrams with their frequencies
        bigrams_file = "english_2grams.csv"
        df = pd.read_csv(bigrams_file)
        bigrams_list = df.iloc[:, 0].astype(str).tolist()
        bigrams_freq = df.iloc[:, 2].tolist()

        # split the received ciphertext into words
        word_list = []
        lines = ciphertext.split('\n')
        for line in lines:
            line = line.strip('\n')
            line = line.split(' ')
            for i in range(len(line)):
                if line[i] != '':
                    # Remove any special characters except '^' and '$'
                    line[i] = ''.join(c for c in line[i] if c.isalnum() or c in {'^', '$'})
                    word_list += [line[i]]  #['you','are','goated']   
        # your code here
        bigram_count={}
        for i in range(len(word_list)-1):
           word=word_list[i]
           for j in range(len(word)):
               bg = word[j:j+2]
               if bg in bigram_count:
                   bigram_count[bg]+=1
               else:
                   bigram_count[bg]=1
        total=sum(bigram_count.values())
        for bg in bigram_count:
            bigram_count[bg]=bigram_count[bg]/total
        
        
        english_dict = {bg.upper(): freq for bg, freq in zip(bigrams_list, bigrams_freq)}
        cipher_sorted = sorted(bigram_count.items(), key=lambda x: x[1], reverse=True)
        english_sorted = sorted(english_dict.items(), key=lambda x: x[1], reverse=True)

        # Build swap map: top cipher bigram → top English bigram
        limit = min(len(cipher_sorted), len(english_sorted))
        bigram_swap = {}
        for i in range(limit):
            cipher_bg, c_freq = cipher_sorted[i]
            english_bg, e_freq = english_sorted[i]
            bigram_swap[cipher_bg] = english_bg  # mapping like 'AB' → 'TH'

        # Apply swap on ciphertext (non-overlapping)
        upper_text = ''.join(c for c in ciphertext if c.isalpha()).upper()
        plaintext = ''
        i = 0
        while i < len(upper_text):
            if i + 1 < len(upper_text):
                bg = upper_text[i:i+2]
                if bg in bigram_swap:
                    plaintext += bigram_swap[bg]
                else:
                    plaintext += bg
                i += 2
            else:
                plaintext += upper_text[i]
                i += 1
                
        
        dictionary_file = "engmix.txt"
        lower = "".join([chr(ord('a') + i) for i in range(26)])
        alphabet = lower
        try:
            infile = open(dictionary_file, 'r', encoding="ISO-8859-15")
            dict_words = infile.readlines()
            dict_list = [[] for _ in range(26)]
            for w in dict_words:
                word = w.strip('\n')
                if word:  # guard empty lines
                    dict_list[alphabet.index(word[0])].append(word)
            infile.close()
        except FileNotFoundError:
            print('Error(load_dictionary_file): failed to open given file')
            dict_list = []
        
        words = []
        for sublist in dict_list:
            for word in sublist:       
                words.append(word)     

        text_words = plaintext.lower().split()

        if not text_words:
            return 0.0

        matches = 0
        for w in text_words:
            if w in words:
                matches += 1

        score = matches / len(text_words)
        return plaintext, score

    @staticmethod
    def brute_force_attack(ciphertext):
        plaintext = ''
        score = 0.0
        computation_time = 0
        size=0
        c=" "
        if any(ch.islower() for ch in ciphertext):
            size=8
            c=CLASS_3
        elif any(ch.isdigit() for ch in ciphertext):
            size=6
            c=CLASS_2
        else:
            size=5
            c=CLASS_1
            
        key = [['' for c in range(size)] for r in range(size)]
        
        
        assert type(ciphertext) == str, 'invalid input'
        
        direction=["clockwise" , "counterclockwise"]
        start=["upper_left" , "upper_right" , "bottom_left" , "bottom_right"]
        obj=PlayfairCipher(c,size,key)
        for i in direction:
            for j in start:
                order = obj.spiral_coords(obj.M_SIZE,i,j)
                for k, (r, c) in enumerate(order):
                    if k < len(obj.BASE):
                        obj.KEY[r][c] = obj.BASE[k]
            plaintext = obj.decrypt(ciphertext)
            new_score = obj.plaintext_score(plaintext)
            if new_score > score:
                score = new_score
                for k, (r, c) in enumerate(order):
                    if k < len(obj.BASE):
                        obj.KEY[r][c] = obj.BASE[k]
        return plaintext, score
    
    @staticmethod
    def cryptanalyze(ciphertext):
        plaintext = ''
        obj=PlayfairCipher()
        p1,s1=obj.bigram_frequency_attack(ciphertext)
        p2,s2=obj.brute_force_attack(ciphertext)
        if s1>s2:
            plaintext=p1
        else:
            plaintext=p2
        return plaintext
    
    @staticmethod
    def spiral_coords(n, direction="clockwise", start_corner="upper_left"):
        coords = []
        
        top, bottom, left, right = 0, n-1, 0, n-1
        
        while top <= bottom and left <= right:
            for j in range(left, right + 1):  # right
                coords.append((top, j))
            top += 1
            for i in range(top, bottom + 1):  # down
                coords.append((i, right))
            right -= 1
            if top <= bottom:
                for j in range(right, left - 1, -1):  # left
                    coords.append((bottom, j))
                bottom -= 1
            if left <= right:
                for i in range(bottom, top - 1, -1):  # up
                    coords.append((i, left))
                left += 1
        
        coords = np.array(coords)
        
        # --- Rotate to match desired start corner ---
        if start_corner == "upper_right":
            coords = np.array([(y, n-1-x) for x, y in coords])
        elif start_corner == "bottom_right":
            coords = np.array([(n-1-x, n-1-y) for x, y in coords])
        elif start_corner == "bottom_left":
            coords = np.array([(n-1-y, x) for x, y in coords])
        
        coords = coords.tolist()
        
        # --- Adjust for counterclockwise ---
        if direction == "counterclockwise":
            coords.reverse()
        
        return coords
